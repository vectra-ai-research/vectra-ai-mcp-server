"""Vectra AI API client wrapper with authentication and rate limiting."""

import asyncio
import json
import math
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin, urlencode, urlparse, parse_qs, quote
import base64

import httpx
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from . import __version__
from .config import API_VERSION, VectraConfig
from .rate_limit import (
    SlidingWindowLimiter,
    WaitTooLong,
    endpoint_key,
    parse_retry_after,
    resolve_limits,
)
from .utils.logging import get_logger

#: Sent on every request to the Vectra API. Tenant-side logging groups calls by
#: this string, so it is the only way to tell which server version a customer is
#: running.
#:
#: It was hardcoded `VectraMCPServer/1.0.0` in two places and never matched a
#: release — the package was at 0.3.2 while the header still said 1.0.0. Binding
#: it to __version__ means it cannot drift again, and gives per-release adoption
#: rather than a single before/after split.
#:
#: Two consequences worth knowing when reading the stats:
#:   * `1.0.0` is now a legacy sentinel. No real release ever emitted it, so any
#:     other value means a post-2026-08 build.
#:   * A source checkout with no install reports `0.0.0+unknown` (the fallback in
#:     __init__.py), which usefully separates development traffic from customers.
USER_AGENT = f"VectraMCPServer/{__version__}"

#: Seconds to wait before the single retry of a 429 on a general endpoint when
#: Vectra sends no Retry-After. A 429 means the request was rejected unprocessed,
#: so retrying is safe for any method.
GENERAL_429_BACKOFF = 1.0


class VectraAPIError(Exception):
    """Custom exception for Vectra API errors."""
    
    def __init__(self, message: str, status_code: Optional[int] = None, response_data: Optional[Dict] = None):
        super().__init__(message)
        self.status_code = status_code
        self.response_data = response_data


class VectraAuthenticationError(VectraAPIError):
    """Authentication-related API errors."""
    pass


class VectraRateLimitError(VectraAPIError):
    """Rate limiting API errors.

    Raised in two situations, told apart by ``local``:

    * ``local=False``: Vectra answered 429.
    * ``local=True``: the client's own pacing refused the call because no slot
      opens soon enough (see ``rate_limit.py``). Nothing was sent to Vectra.

    ``retry_after`` is whole seconds to wait before trying again, or None when
    the server gave no hint and the endpoint has no pacing of its own.
    """

    def __init__(
        self,
        message: str,
        status_code: Optional[int] = None,
        response_data: Optional[Dict] = None,
        retry_after: Optional[int] = None,
        local: bool = False,
    ):
        super().__init__(message, status_code=status_code, response_data=response_data)
        self.retry_after = retry_after
        self.local = local


class VectraNotFoundError(VectraAPIError):
    """Resource not found API errors."""
    pass


#: Vectra's OAuth token endpoint allows about one request per 30 seconds per
#: API client. Used only when a 429 arrives without a Retry-After header.
TOKEN_DEFAULT_WAIT = 30
#: Longest the client will wait inside a call for the token endpoint to reopen.
TOKEN_MAX_WAIT = 35


class TokenManager:
    """Manages OAuth2 token lifecycle."""
    
    def __init__(self, client_id: str, client_secret: str, token_url: str):
        self.client_id = client_id
        self.client_secret = client_secret
        self.token_url = token_url
        self._access_token: Optional[str] = None
        self._token_expires_at: Optional[float] = None
        self._token_lock = asyncio.Lock()
        self._token_blocked_until: float = 0.0
        self.logger = get_logger(__name__)
    
    async def get_access_token(self) -> str:
        """Get valid access token, refreshing if necessary."""
        async with self._token_lock:
            if self._is_token_valid():
                return self._access_token
            
            await self._refresh_token()
            return self._access_token
    
    def _is_token_valid(self) -> bool:
        """Check if current token is valid and not expired."""
        if not self._access_token or not self._token_expires_at:
            return False
        
        # Add 60 second buffer for token expiration
        return time.time() < (self._token_expires_at - 60)
    
    async def _refresh_token(self) -> None:
        """Refresh OAuth2 access token."""
        self.logger.info("Refreshing OAuth2 access token")
        
        data = {
            "grant_type": "client_credentials",
            "client_id": self.client_id,
            "client_secret": self.client_secret,
        }
        payload = {
            "grant_type": "client_credentials"
        }
        auth_string = self.client_id+':'+self.client_secret
        auth_string_base64 = base64.b64encode(auth_string.encode('ascii'))

        # Vectra's token endpoint allows about one request per 30 seconds per
        # API client. After a 429, do not ask again until the window has passed:
        # fail fast instead of sending a request that is certain to be refused.
        remaining = self._token_blocked_until - time.time()
        if remaining > 0:
            wait = math.ceil(remaining)
            raise VectraRateLimitError(
                f"Vectra's token endpoint is rate limiting this API client; "
                f"retry in {wait} seconds",
                status_code=429,
                retry_after=wait,
                local=True,
            )

        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            'Authorization': 'Basic ' + auth_string_base64.decode('ascii')
        }

        async with httpx.AsyncClient() as client:
            try:
                for attempt in (1, 2):
                    response = await client.post(
                        url=self.token_url,
                        data=payload,
                        headers=headers,
                        timeout=30.0
                    )
                    if response.status_code != 429:
                        break
                    wait = parse_retry_after(response.headers.get("Retry-After")) \
                        or TOKEN_DEFAULT_WAIT
                    if attempt == 1 and wait <= TOKEN_MAX_WAIT:
                        self.logger.warning(
                            "Token endpoint returned 429; retrying once in %ss", wait
                        )
                        await asyncio.sleep(wait)
                        continue
                    self._token_blocked_until = time.time() + wait
                    raise VectraRateLimitError(
                        f"Vectra's token endpoint is rate limiting this API client; "
                        f"retry in {wait} seconds",
                        status_code=429,
                        retry_after=wait,
                    )
                response.raise_for_status()

                token_data = response.json()
                self._access_token = token_data["access_token"]
                expires_in = token_data.get("expires_in", 3600)
                self._token_expires_at = time.time() + expires_in

                self.logger.info("OAuth2 token refreshed successfully")

            except VectraAPIError:
                raise
            except httpx.HTTPStatusError as e:
                if e.response.status_code == 401:
                    raise VectraAuthenticationError(
                        "Invalid OAuth2 credentials",
                        status_code=401
                    )
                raise VectraAPIError(
                    f"Token refresh failed: {e}",
                    status_code=e.response.status_code
                )
            except Exception as e:
                raise VectraAPIError(f"Token refresh error: {e}")


class RateLimiter:
    """Token bucket rate limiter.

    Refills at `requests_per_period` per `period` seconds and holds at most
    `burst` tokens (default: one period's worth). Vectra's v3.5 limit is 8 a
    second with a burst of 20, so the two are separate numbers.
    """
    
    def __init__(self, requests_per_period: int, period: int, burst: Optional[int] = None):
        self.requests_per_period = requests_per_period
        self.period = period
        self.capacity = max(int(burst or requests_per_period), 1)
        self.tokens = self.capacity
        self.last_update = time.time()
        self._lock = asyncio.Lock()
    
    async def acquire(self) -> None:
        """Acquire a token for rate limiting."""
        async with self._lock:
            now = time.time()
            time_passed = now - self.last_update
            
            # Add tokens based on time passed
            self.tokens = min(
                self.capacity,
                self.tokens + (time_passed * self.requests_per_period / self.period)
            )
            self.last_update = now
            
            if self.tokens < 1:
                # Calculate wait time
                wait_time = (1 - self.tokens) * self.period / self.requests_per_period
                await asyncio.sleep(wait_time)
                # The token we waited for is spent. Restart the clock from now:
                # leaving it at the pre-sleep time credited the slept interval
                # again on the next call and doubled the effective rate.
                self.tokens = 0
                self.last_update = time.time()
            else:
                self.tokens -= 1


class VectraClient:
    """Vectra AI API client with authentication and rate limiting."""
    
    def __init__(self, config: VectraConfig):
        self.config = config
        self.logger = get_logger(__name__)
        
        # Initialize token manager
        self.token_manager = TokenManager(
            client_id=config.client_id,
            client_secret=config.client_secret,
            token_url=config.oauth_token_url
        )
        
        # Initialize rate limiter
        self.rate_limiter = RateLimiter(
            requests_per_period=config.rate_limit_requests,
            period=config.rate_limit_period,
            burst=getattr(config, "rate_limit_burst", None),
        )

        # Endpoints Vectra limits more tightly than the general limiter above.
        # POST /investigations/ allows 5 a minute; see rate_limit.py.
        self._endpoint_limiters: Dict[tuple, SlidingWindowLimiter] = {
            key: SlidingWindowLimiter(limit) for key, limit in resolve_limits().items()
        }

        # HTTP client configuration
        self.client = httpx.AsyncClient(
            timeout=httpx.Timeout(config.request_timeout),
            limits=httpx.Limits(max_connections=10, max_keepalive_connections=5)
        )
    
    async def __aenter__(self):
        return self
    
    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.close()
    
    async def close(self) -> None:
        """Close the HTTP client."""
        await self.client.aclose()
    
    def _endpoint_limiter(self, method: str, endpoint: str) -> Optional[SlidingWindowLimiter]:
        """The tighter limiter for this endpoint, if Vectra limits it separately."""
        limiters = getattr(self, "_endpoint_limiters", None)
        if not limiters:
            return None
        return limiters.get(endpoint_key(method, endpoint))

    @retry(
        stop=stop_after_attempt(3),
        wait=wait_exponential(multiplier=1, min=1, max=10),
        retry=retry_if_exception_type((httpx.ConnectError, httpx.TimeoutException))
    )
    async def _make_request(
        self,
        method: str,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        data: Optional[Dict[str, Any]] = None,
        json_data: Optional[Dict[str, Any]] = None,
        api_version: Optional[str] = None,
        _retried_429: bool = False,
    ) -> Dict[str, Any]:
        """Make authenticated HTTP request to Vectra API.

        Args:
            api_version: Override the configured API version for this call only,
                e.g. "v3.5". Defaults to the configured version (v3.5).
        """
        # The endpoint's own limit comes first: waiting for it should not hold a
        # slot in the general limiter.
        endpoint_limiter = self._endpoint_limiter(method, endpoint)
        if endpoint_limiter is not None:
            limit = endpoint_limiter.limit
            try:
                waited = await endpoint_limiter.acquire()
            except WaitTooLong as e:
                raise VectraRateLimitError(
                    f"Vectra allows {limit.requests} {method.upper()} requests per "
                    f"{limit.period:g} seconds to /{endpoint.strip('/')}/. The next slot "
                    f"opens in {e.retry_after} seconds.",
                    status_code=429,
                    retry_after=e.retry_after,
                    local=True,
                )
            if waited >= 1:
                self.logger.info(
                    "Paced %s /%s: waited %.0fs for a free slot (limit %d per %gs)",
                    method.upper(), endpoint.strip("/"), waited, limit.requests, limit.period,
                )

        # Get the access token BEFORE taking a general-limiter token. A cold or
        # refreshing token can take seconds; pacing first and fetching second let
        # every waiting request leave together afterwards, defeating the limit.
        access_token = await self.token_manager.get_access_token()

        # Pace immediately before sending, so Vectra sees the rate we intended.
        await self.rate_limiter.acquire()

        # Build URL
        api_base = (
            self.config.api_base_url if api_version is None
            else f"{self.config.base_url}/api/{api_version}"
        )
        url = urljoin(api_base + "/", endpoint.lstrip("/"))

        # Prepare headers
        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "application/json",
            "User-Agent": USER_AGENT,
        }
        
        # Log request
        self.logger.debug(f"Making {method} request to {url}", extra={
            "method": method,
            "url": url,
            "params": params
        })
        
        try:
            response = await self.client.request(
                method=method,
                url=url,
                params=params,
                data=data,
                json=json_data,
                headers=headers
            )
            
            # Handle response
            if response.status_code == 401:
                raise VectraAuthenticationError(
                    "Authentication failed - check credentials",
                    status_code=401
                )
            elif response.status_code == 403:
                raise VectraAuthenticationError(
                    "Access forbidden - insufficient permissions",
                    status_code=403
                )
            elif response.status_code == 404:
                raise VectraNotFoundError(
                    "Resource not found",
                    status_code=404
                )
            elif response.status_code == 429:
                # Vectra says no despite our pacing, usually because another
                # process shares this tenant's budget. Honor its hint, and hold
                # our own later calls to this endpoint for as long.
                retry_after = parse_retry_after(response.headers.get("Retry-After"))
                if endpoint_limiter is not None:
                    retry_after = retry_after or math.ceil(endpoint_limiter.limit.period)
                    endpoint_limiter.penalize(retry_after)
                if endpoint_limiter is None and not _retried_429:
                    # One retry for the general limit. Endpoints with their own
                    # pacing (Investigate submit) report to the caller instead.
                    wait = float(retry_after) if retry_after else GENERAL_429_BACKOFF
                    self.logger.warning(
                        "429 on %s /%s; retrying once after %.1fs", method.upper(), endpoint.strip("/"), wait
                    )
                    await asyncio.sleep(wait)
                    return await self._make_request(
                        method, endpoint, params=params, data=data, json_data=json_data,
                        api_version=api_version, _retried_429=True,
                    )
                message = "Rate limit exceeded"
                if retry_after:
                    message += f"; retry after {retry_after} seconds"
                raise VectraRateLimitError(
                    message,
                    status_code=429,
                    retry_after=retry_after,
                )
            elif not response.is_success:
                error_msg = f"API request failed with status {response.status_code}"
                try:
                    error_data = response.json()
                    if "message" in error_data:
                        error_msg += f": {error_data['message']}"
                except:
                    error_msg += f": {response.text}"
                
                raise VectraAPIError(
                    error_msg,
                    status_code=response.status_code,
                    response_data=error_data if 'error_data' in locals() else None
                )
            
            # Parse JSON response
            if response.headers.get("content-type", "").startswith("application/json"):
                return response.json()
            else:
                return {"data": response.text}
        
        except httpx.HTTPStatusError as e:
            raise VectraAPIError(f"HTTP error: {e}", status_code=e.response.status_code)
        except httpx.RequestError as e:
            raise VectraAPIError(f"Request error: {e}")
    
    async def _get_all_pages(
        self,
        endpoint: str,
        params: Optional[Dict[str, Any]] = None,
        max_pages: int = 1000
    ) -> Dict[str, Any]:
        """
        Fetch all pages from a paginated endpoint and return combined results.
        
        Args:
            endpoint: API endpoint to call
            params: Query parameters for the request
            max_pages: Maximum number of pages to fetch (safety limit)
            
        Returns:
            Dict with same structure as single page response but with all results combined:
            {
                "count": total_count,
                "next": null,
                "previous": null,
                "results": [all_items_from_all_pages]
            }
        """
        if params is None:
            params = {}
        
        all_results = []
        current_params = params.copy()
        pages_fetched = 0
        
        # Remove any existing page parameter to start from page 1
        current_params.pop("page", None)
        
        self.logger.debug(f"Starting auto-pagination for {endpoint}")
        
        while pages_fetched < max_pages:
            try:
                response = await self._make_request("GET", endpoint, params=current_params)
                
                # Check if this is a paginated response
                if not isinstance(response, dict) or "results" not in response:
                    # Not a paginated response, return as-is
                    return response
                
                # Add results from current page
                page_results = response.get("results", [])
                all_results.extend(page_results)
                pages_fetched += 1
                
                self.logger.debug(f"Fetched page {pages_fetched}, got {len(page_results)} items, total: {len(all_results)}")
                
                # Check if there's a next page
                next_url = response.get("next")
                if not next_url:
                    # No more pages
                    break
                
                # Extract page number from next URL
                try:
                    parsed_url = urlparse(next_url)
                    query_params = parse_qs(parsed_url.query)
                    next_page = query_params.get("page", [None])[0]
                    
                    if next_page:
                        current_params["page"] = int(next_page)
                    else:
                        # No page parameter in next URL, break to avoid infinite loop
                        break
                        
                except (ValueError, TypeError) as e:
                    self.logger.warning(f"Could not parse next page URL: {next_url}, error: {e}")
                    break
                    
            except Exception as e:
                self.logger.error(f"Error during pagination at page {pages_fetched + 1}: {e}")
                if pages_fetched == 0:
                    # Nothing fetched: an empty list here would read as "no
                    # results" when the request actually failed.
                    raise
                # Later page failed: return what we have so far
                break
        
        if pages_fetched >= max_pages:
            self.logger.warning(f"Reached maximum page limit ({max_pages}) for {endpoint}")
        
        # Return combined response with same structure
        return {
            "count": len(all_results),
            "next": None,
            "previous": None,
            "results": all_results
        }
    
    # Account endpoints
    async def get_accounts(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ordering: Optional[str] = None,
        account_type: Optional[str] = None,
        state: Optional[str] = None,
        severity: Optional[str] = None,
        min_threat: Optional[int] = None,
        max_threat: Optional[int] = None,
        min_certainty: Optional[int] = None,
        max_certainty: Optional[int] = None,
        tags: Optional[str] = None,
        name: Optional[str] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of accounts with filtering."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            "ordering": ordering,
            "account_type": account_type,
            "state": state,
            "severity": severity,
            "min_threat": min_threat,
            "max_threat": max_threat,
            "min_certainty": min_certainty,
            "max_certainty": max_certainty,
            "tags": tags,
            "name": name,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("accounts", params)
        else:
            return await self._make_request("GET", "accounts", params=params)
    
    async def get_account(
        self, 
        account_id: int,
        fields: Optional[List[str]] = None,
        exclude_fields: Optional[List[str]] = None,
        include_access_history: Optional[bool] = None,
        include_detection_summaries: Optional[bool] = None,
        include_external: Optional[bool] = None,
        src_linked_account: Optional[str] = None
    ) -> Dict[str, Any]:
        """Get specific account by ID with optional field filtering and additional parameters."""
        params = {}
        if fields:
            params["fields"] = ",".join(fields)
        if exclude_fields:
            params["exclude_fields"] = ",".join(exclude_fields)
        if include_access_history is not None:
            params["include_access_history"] = include_access_history
        if include_detection_summaries is not None:
            params["include_detection_summaries"] = include_detection_summaries
        if include_external is not None:
            params["include_external"] = include_external
        if src_linked_account:
            params["src_linked_account"] = src_linked_account
        return await self._make_request("GET", f"accounts/{account_id}", params=params)
    
    # Host endpoints
    async def get_hosts(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ordering: Optional[str] = None,
        state: Optional[str] = None,
        severity: Optional[str] = None,
        min_threat: Optional[int] = None,
        max_threat: Optional[int] = None,
        min_certainty: Optional[int] = None,
        max_certainty: Optional[int] = None,
        is_key_asset: Optional[bool] = None,
        name: Optional[str] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of hosts with filtering."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            "ordering": ordering,
            "state": state,
            "severity": severity,
            "min_threat": min_threat,
            "max_threat": max_threat,
            "min_certainty": min_certainty,
            "max_certainty": max_certainty,
            "is_key_asset": is_key_asset,
            "name": name,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("hosts", params)
        else:
            return await self._make_request("GET", "hosts", params=params)
    
    #: Response verbosity of GET /api/v3.5/hosts. `host_artifact_set` (the
    #: asset-inventory payload) is carried only at the larger sizes, and
    #: `detailed` on a big page will swamp an agent's context, which is why the
    #: tool layer defaults to `regular` and caps page size.
    HOST_SIZES = ("small", "regular", "detailed")

    async def get_hosts_v35(
        self,
        size: str = "regular",
        page: int = 1,
        page_size: int = 50,
        name: Optional[str] = None,
        last_source: Optional[str] = None,
        state: Optional[str] = None,
        tags: Optional[str] = None,
        ordering: Optional[str] = None,
    ) -> Dict[str, Any]:
        """List hosts with a selectable response size. GET /api/v3.5/hosts/

        Separate from get_hosts() on purpose: that call stays on the
        server-wide default API version and is relied on by lookup_host_by_ip.
        This one pins v3.5, the only version that accepts `size`.
        """
        if size not in self.HOST_SIZES:
            raise ValueError(f"size must be one of {self.HOST_SIZES}, got {size!r}")
        params: Dict[str, Any] = {"size": size, "page": page, "page_size": page_size}
        for key, value in (
            ("name", name),
            ("last_source", last_source),
            ("state", state),
            ("tags", tags),
            ("ordering", ordering),
        ):
            if value is not None:
                params[key] = value
        return await self._make_request(
            "GET", "hosts/", params=params, api_version=API_VERSION
        )

    async def get_host(self, host_id: int) -> Dict[str, Any]:
        """Get specific host by ID."""
        return await self._make_request("GET", f"hosts/{host_id}")
    
    # Entity endpoints
    async def get_entities(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ordering: Optional[str] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of entities with filtering."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            "ordering": ordering,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("entities", params)
        else:
            return await self._make_request("GET", "entities", params=params)
    
    async def get_entity(self, entity_id: int, entity_type: str) -> Dict[str, Any]:
        """Get specific entity by ID."""
        params = {"type": entity_type}
        return await self._make_request("GET", f"entities/{entity_id}", params=params)
    
    # Detection endpoints
    async def get_detections(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ordering: Optional[str] = None,
        detection_category: Optional[str] = None,
        detection_type: Optional[str] = None,
        state: Optional[str] = None,
        min_threat: Optional[int] = None,
        max_threat: Optional[int] = None,
        min_certainty: Optional[int] = None,
        max_certainty: Optional[int] = None,
        is_targeting_key_asset: Optional[bool] = None,
        src_ip: Optional[str] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of detections with filtering."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            "ordering": ordering,
            "detection_category": detection_category,
            "detection_type": detection_type,
            "state": state,
            "min_threat": min_threat,
            "max_threat": max_threat,
            "min_certainty": min_certainty,
            "max_certainty": max_certainty,
            "is_targeting_key_asset": is_targeting_key_asset,
            "src_ip": src_ip,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("detections", params)
        else:
            return await self._make_request("GET", "detections", params=params)
    
    async def get_detection(self, detection_id: int) -> Dict[str, Any]:
        """Get specific detection by ID."""
        return await self._make_request("GET", f"detections/{detection_id}")
    
    # Detection Action endpoints
    async def mark_detection_fixed(self, detection_ids: list, fixed_status: bool) -> Dict[str, Any]:
        """Marks or unmark detection as fixed."""

        mark_data = {
            "detectionIdList": detection_ids,
            "mark_as_fixed": str(fixed_status)
        }
        return await self._make_request("PATCH", f"detections", json_data=mark_data)

    async def close_detections(self, detection_ids: list, reason: str) -> Dict[str, Any]:
        """Close one or more detections with a reason (remediated or benign).

        PATCH /detections/close/ -- the bulk form. Closing stops a detection
        contributing to entity scoring.
        """
        return await self._make_request(
            "PATCH",
            "detections/close/",
            json_data={"detectionIdList": detection_ids, "reason": reason},
        )

    #: Every value of the v3.5 events `investigation_status` enum. The API
    #: defaults this filter to "open", so a query that omits it silently returns
    #: nothing for a detection in any other state.
    INVESTIGATION_STATUSES = (
        "open", "acknowledged", "escalated", "paused", "closed", "expired",
    )

    async def get_detection_events(
        self,
        detection_id: int,
        size: str = "small",
        investigation_status: Optional[str] = None,
        change_type: Optional[str] = None,
        limit: int = 200,
    ) -> Dict[str, Any]:
        """Fetch the event history for one detection (v3.5 events endpoint).

        GET /api/v3.5/events/detections/ -- an append-only change log. Carries
        `change_type` and `mitre`, neither of which the detection resource
        exposes.

        The API's `investigation_status` filter **defaults to "open"**, so
        omitting it hides every event for a detection that has since been
        acknowledged, escalated, paused, closed or expired. Since GET
        /detections does not return `investigation_status` either, a caller has
        no way to know which value to ask for. So when investigation_status is
        None this sweeps all six and merges, deduped by event id.
        """
        statuses = (
            [investigation_status] if investigation_status
            else list(self.INVESTIGATION_STATUSES)
        )

        merged: Dict[Any, Dict[str, Any]] = {}
        for status in statuses:
            params = {
                "detection_id": detection_id,
                "size": size,
                "investigation_status": status,
                "limit": limit,
                "ordering": "event_timestamp",
            }
            if change_type:
                params["change_type"] = change_type
            response = await self._make_request(
                "GET", "events/detections/", params=params, api_version=API_VERSION
            )
            for event in response.get("events", []) or []:
                merged[event.get("id")] = event

        events = sorted(
            merged.values(), key=lambda e: (e.get("event_timestamp") or "", e.get("id") or 0)
        )
        return {
            "events": events,
            "count": len(events),
            "statuses_queried": statuses,
        }

    async def set_detection_workflow_state(
        self,
        detection_ids: list,
        external_reference_id: Optional[str] = None,
        investigation_status: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Set customer-specified workflow metadata on detections (v3.5).

        PATCH /api/v3.5/detections/ -- sets `external_reference_id` (a reference
        to an item in an external system, e.g. a ticket) and/or
        `investigation_status`.

        Note these are write-only from the detection resource's perspective:
        GET /detections does not return them. Read them back via
        get_detection_events.
        """
        payload: Dict[str, Any] = {"detectionIdList": detection_ids}
        if external_reference_id is not None:
            payload["external_reference_id"] = external_reference_id
        if investigation_status is not None:
            payload["investigation_status"] = investigation_status
        return await self._make_request(
            "PATCH", "detections/", json_data=payload, api_version=API_VERSION
        )

    async def reopen_detections(self, detection_ids: list) -> Dict[str, Any]:
        """Re-open one or more previously closed detections.

        PATCH /detections/open/ -- the bulk form. Opening triggers a rescore of
        the affected entities.
        """
        return await self._make_request(
            "PATCH",
            "detections/open/",
            json_data={"detectionIdList": detection_ids},
        )
    
    # Event endpoints
    async def get_events(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ordering: Optional[str] = None,
        category: Optional[str] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of events with filtering."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            "ordering": ordering,
            "category": category,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("events", params)
        else:
            return await self._make_request("GET", "events", params=params)
    
    # Assignment endpoints
    async def get_assignments(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ordering: Optional[str] = None,
        resolved: Optional[bool] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of assignments with filtering."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            "ordering": ordering,
            "resolved": resolved,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("assignments", params)
        else:
            return await self._make_request("GET", "assignments", params=params)
    
    async def get_assignment(self, assignment_id: int) -> Dict[str, Any]:
        """Get specific assignment by ID."""
        return await self._make_request("GET", f"assignments/{assignment_id}")
    
    async def create_assignment(self, assignment_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create new assignment."""
        return await self._make_request("POST", "assignments", json_data=assignment_data)
    
    async def delete_assignment(self, assignment_id: int) -> Dict[str, Any]:
        """Get specific assignment by ID."""
        return await self._make_request("DELETE", f"assignments/{assignment_id}")
    
    async def update_assignment(self, assignment_id: int, update_data: Dict[str, Any]) -> Dict[str, Any]:
        """Update existing assignment."""
        return await self._make_request("PATCH", f"assignments/{assignment_id}", json_data=update_data)
    
    # Health endpoints
    async def get_health(self) -> Dict[str, Any]:
        """Get overall platform health status."""
        return await self._make_request("GET", "health")

    async def get_edr_health(self) -> Dict[str, Any]:
        """Get summary health status for EDR integrations."""
        return await self._make_request("GET", "health/edr")

    async def get_edr_health_details(
        self,
        edr_type: Optional[str] = None,
        live: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Get detailed health status for EDR integrations."""
        params = {k: v for k, v in {
            "edr_type": edr_type,
            "live": live,
        }.items() if v is not None}
        return await self._make_request("GET", "health/edr/details", params=params)

    async def get_external_connectors_health(self) -> Dict[str, Any]:
        """Get summary health status for external connectors."""
        return await self._make_request("GET", "health/external_connectors")

    async def get_external_connectors_health_details(
        self,
        connector_type: Optional[str] = None,
        live: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Get detailed health status for external connectors."""
        params = {k: v for k, v in {
            "connector_type": connector_type,
            "live": live,
        }.items() if v is not None}
        return await self._make_request(
            "GET", "health/external_connectors/details", params=params
        )

    async def ping_network_brain(self) -> Dict[str, Any]:
        """Ping the Network Brain health endpoint."""
        return await self._make_request("GET", "health/network_brain/ping")
    
    # Notes endpoints
    async def add_entity_note(self, entity_id: int, type: str, note: str) -> Dict[str, Any]:
        """Add note to entity."""
        return await self._make_request("POST", f"/entities/{entity_id}/notes", params={"type": type}, data={"note": note})
    
    # Tagging endpoints
    async def add_tags(self, entity_type: str, entity_id: int, tags: List[str]) -> Dict[str, Any]:
        """Add tags to entity."""
        tag_data = {"tags": tags}
        return await self._make_request("PATCH", f"{entity_type}s/{entity_id}/tags", json_data=tag_data)
    
    # Groups endpoints
    async def get_groups(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ordering: Optional[str] = None,
        group_type: Optional[str] = None,
        name: Optional[str] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of groups with filtering."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            "ordering": ordering,
            "type": group_type,
            "name": name,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("groups", params)
        else:
            return await self._make_request("GET", "groups", params=params)
    
    async def get_group(self, group_id: int) -> Dict[str, Any]:
        """Get specific group by ID."""
        return await self._make_request("GET", f"groups/{group_id}")
    
    async def create_group(self, group_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create new group."""
        return await self._make_request("POST", "groups", json_data=group_data)
    
    async def update_group(
        self,
        group_id: int,
        update_data: Dict[str, Any],
        membership_action: Optional[str] = None
    ) -> Dict[str, Any]:
        """Update existing group.

        Args:
            group_id: ID of the group to update.
            update_data: Body payload (e.g. {"members": [...]}).
            membership_action: How to apply the member list — "append" adds the
                supplied members, "remove" deletes them, "replace" (default) overwrites
                the entire membership list.
        """
        params = {}
        if membership_action:
            params["membership_action"] = membership_action
        return await self._make_request(
            "PATCH", f"groups/{group_id}", params=params or None, json_data=update_data
        )
    
    async def delete_group(self, group_id: int) -> Dict[str, Any]:
        """Delete group."""
        return await self._make_request("DELETE", f"groups/{group_id}")
    
    async def get_group_members(
        self,
        group_id: int,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get group members."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages(f"groups/{group_id}/members", params)
        else:
            return await self._make_request("GET", f"groups/{group_id}/members", params=params)

    # Rules endpoints
    async def get_rules(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ordering: Optional[str] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of triage rules with filtering."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            "ordering": ordering,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("rules", params)
        else:
            return await self._make_request("GET", "rules", params=params)
    
    async def get_rule(self, rule_id: int) -> Dict[str, Any]:
        """Get specific triage rule by ID."""
        return await self._make_request("GET", f"rules/{rule_id}")
    
    async def create_rule(self, rule_data: Dict[str, Any]) -> Dict[str, Any]:
        """Create new triage rule."""
        return await self._make_request("POST", "rules", json_data=rule_data)
    
    async def update_rule(self, rule_id: int, update_data: Dict[str, Any]) -> Dict[str, Any]:
        """Update existing triage rule."""
        return await self._make_request("PATCH", f"rules/{rule_id}", json_data=update_data)
    
    async def delete_rule(self, rule_id: int) -> Dict[str, Any]:
        """Delete triage rule."""
        return await self._make_request("DELETE", f"rules/{rule_id}")

    # Users endpoints
    async def get_users(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of users."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("users", params)
        else:
            return await self._make_request("GET", "users", params=params)
    
    async def get_user(self, user_id: int) -> Dict[str, Any]:
        """Get specific user by ID."""
        return await self._make_request("GET", f"users/{user_id}")
    
    async def get_user_roles(self) -> Dict[str, Any]:
        """Get available user roles."""
        return await self._make_request("GET", "users/roles")

    # Lockdown endpoints
    async def get_lockdown_status(self, **kwargs) -> Dict[str, Any]:
        """Get lockdown status."""
        params = {k: v for k, v in kwargs.items() if v is not None}
        return await self._make_request("GET", "lockdown", params=params)
    
    async def initiate_lockdown(self, lockdown_data: Dict[str, Any]) -> Dict[str, Any]:
        """Initiate lockdown operation."""
        return await self._make_request("POST", "lockdown", json_data=lockdown_data)

    # Threat feeds endpoints
    async def get_threat_feeds(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        ordering: Optional[str] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get list of threat feeds."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            "ordering": ordering,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("threatFeeds", params)
        else:
            return await self._make_request("GET", "threatFeeds", params=params)
    
    async def get_threat_feed(self, feed_id: int) -> Dict[str, Any]:
        """Get specific threat feed by ID."""
        return await self._make_request("GET", f"threatFeeds/{feed_id}")
    
    async def upload_threat_feed(self, feed_data: Dict[str, Any]) -> Dict[str, Any]:
        """Upload new threat feed."""
        return await self._make_request("POST", "threatFeeds", json_data=feed_data)
    
    async def delete_threat_feed(self, feed_id: int) -> Dict[str, Any]:
        """Delete threat feed."""
        return await self._make_request("DELETE", f"threatFeeds/{feed_id}")

    # Unique hosts endpoints
    async def get_unique_hosts_observed(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get unique hosts observed statistics."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("unique_hosts_observed", params)
        else:
            return await self._make_request("GET", "unique_hosts_observed", params=params)
    
    async def get_unique_hosts_monthly(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get monthly unique hosts observed statistics."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("unique_hosts_observed_monthly", params)
        else:
            return await self._make_request("GET", "unique_hosts_observed_monthly", params=params)

    # Vectra Match endpoints
    async def get_vectra_match_stats(self) -> Dict[str, Any]:
        """Get Vectra Match statistics."""
        return await self._make_request("GET", "vectra-match/stats")
    
    async def get_vectra_match_rules(
        self,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
        auto_paginate: bool = False,
        **kwargs
    ) -> Dict[str, Any]:
        """Get Vectra Match rules."""
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
            **kwargs
        }.items() if v is not None}
        
        if auto_paginate:
            return await self._get_all_pages("vectra-match/rules", params)
        else:
            return await self._make_request("GET", "vectra-match/rules", params=params)
    
    async def get_vectra_match_status(self) -> Dict[str, Any]:
        """Get Vectra Match status."""
        return await self._make_request("GET", "vectra-match/status")
    
    async def get_vectra_match_enablement(self) -> Dict[str, Any]:
        """Get Vectra Match enablement status."""
        return await self._make_request("GET", "vectra-match/enablement")
    
    async def get_vectra_match_available_devices(self) -> Dict[str, Any]:
        """Get available devices for Vectra Match."""
        return await self._make_request("GET", "vectra-match/available-devices")
    
    # Vectra pcap endpoints
    async def get_detection_pcap(self, detection_id: int) -> bytes:
        """Download PCAP file for a specific detection.

        Returns raw bytes so callers can base64-encode or save directly.
        Raises VectraAPIError / VectraNotFoundError on failure.
        """
        await self.rate_limiter.acquire()
        access_token = await self.token_manager.get_access_token()
        url = urljoin(self.config.api_base_url + "/", f"detections/{detection_id}/pcap")

        headers = {
            "Authorization": f"Bearer {access_token}",
            "Accept": "*/*",
            "User-Agent": USER_AGENT,
        }

        self.logger.debug("Downloading PCAP for detection %s", detection_id)

        try:
            response = await self.client.request("GET", url, headers=headers)

            if response.status_code == 404:
                raise VectraNotFoundError(
                    f"No PCAP available for detection {detection_id}",
                    status_code=404,
                )
            if response.status_code == 406:
                raise VectraNotFoundError(
                    f"No PCAP data available for detection {detection_id}. "
                    f"PCAPs are only generated for network-based detections "
                    f"(not cloud/log-based detections such as M365, Azure AD, or AWS).",
                    status_code=406,
                )
            if response.status_code == 401:
                raise VectraAuthenticationError(
                    "Authentication failed - check credentials", status_code=401
                )
            if not response.is_success:
                raise VectraAPIError(
                    f"PCAP download failed with status {response.status_code}",
                    status_code=response.status_code,
                )

            return response.content

        except (VectraAPIError, VectraAuthenticationError, VectraNotFoundError):
            raise
        except httpx.RequestError as e:
            raise VectraAPIError(f"Request error downloading PCAP: {e}")
    
    # Vectra lockdown endpoints
    async def get_lockdown_entities(self) -> Dict[str, Any]:
        """Get Vectra Match statistics."""
        return await self._make_request("GET", f"lockdown")

    # Investigation endpoints
    async def create_investigation(self, query: str, version: str = "1.0") -> Dict[str, Any]:
        """Submit an investigation SQL query.

        Args:
            query: SQL query string in the supported Trino-like dialect.
            version: Query language version (default "1.0").

        Returns:
            Dict containing requestId and searchableRange.
        """
        return await self._make_request(
            "POST",
            "investigations",
            json_data={"query": query, "version": version},
        )

    async def get_investigation_results(
        self,
        request_id: str,
        page: Optional[int] = None,
        page_size: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Poll for investigation query results.

        Args:
            request_id: UUID returned by create_investigation.
            page: Page number (1-indexed).
            page_size: Number of results per page.

        Returns:
            Dict with status, results (columns + data), pagination, etc.
        """
        params = {k: v for k, v in {
            "page": page,
            "page_size": page_size,
        }.items() if v is not None}

        return await self._make_request(
            "GET",
            f"investigations/{request_id}",
            params=params,
        )

    # Investigate discovery (v3.5)
    #
    # What tables exist on this tenant, and what fields each one has. Submit and
    # poll stay on the default version: the v3.5 contract documents no
    # POST/GET /investigations/, only these four.
    #
    # The live response shapes differ from the contract (verified 2026-10-30):
    # the schema catalog and each schema arrive under `results`, not `data`, and
    # a table record has `name`, not `id`. These methods return the body as
    # received; tolerance lives in the tool layer.
    async def list_investigation_tables(
        self,
        category: Optional[str] = None,
        source_type: Optional[str] = None,
        source_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """GET /api/v3.5/investigations/tables/ -- tables available to this tenant."""
        params = {k: v for k, v in {
            "category": category,
            "source_type": source_type,
            "source_id": source_id,
        }.items() if v is not None}
        return await self._make_request(
            "GET", "investigations/tables/", params=params or None, api_version=API_VERSION
        )

    async def get_investigation_table(self, table: str) -> Dict[str, Any]:
        """GET /api/v3.5/investigations/tables/{table}/"""
        return await self._make_request(
            "GET", f"investigations/tables/{quote(table, safe='')}/", api_version=API_VERSION
        )

    async def list_investigation_schemas(self) -> Dict[str, Any]:
        """GET /api/v3.5/investigations/schemas/ -- every table with a schema.

        Global, not per tenant: it can name tables this tenant has no data for.
        """
        return await self._make_request(
            "GET", "investigations/schemas/", api_version=API_VERSION
        )

    async def get_investigation_table_schema(self, table_name: str) -> Dict[str, Any]:
        """GET /api/v3.5/investigations/schemas/{table_name}/ -- every field of one table."""
        return await self._make_request(
            "GET",
            f"investigations/schemas/{quote(table_name, safe='')}/",
            api_version=API_VERSION,
        )

    # Search functionality
    # ------------------------------------------------------------------
    # Posture findings (v3.5)
    #
    # A different axis from detections: detections say something is happening,
    # findings say what makes it possible. Standing exposure rather than active
    # behaviour, with its own lifecycle (Open / In Progress / Risk Accepted)
    # instead of triage-to-verdict.
    #
    # Every findings path is tagged `unreleased` in the API contract, so these
    # may 404 or 403 on a tenant where the feature is not enabled. Callers
    # should surface that plainly rather than treating it as a failure.
    #
    # Server-side `ordering` accepts ONLY `severity`. The contract states that
    # first_seen, last_seen, status and asset_count are not sortable. Do not
    # sort those client-side across pages — you can only order the page you
    # fetched, which yields a plausible and wrong "most recent" list. Filter
    # with last_seen_gte instead.
    # ------------------------------------------------------------------

    #: Response verbosity. `detailed` adds pivot, asset_count and
    #: resolution_counts; combined with a large page it will swamp an agent's
    #: context, which is why the tool layer defaults to `regular`.
    FINDING_SIZES = ("small", "regular", "detailed")

    async def get_findings(
        self,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        status: Optional[str] = None,
        resolution: Optional[str] = None,
        finding_type_uid: Optional[str] = None,
        first_seen_gte: Optional[str] = None,
        last_seen_gte: Optional[str] = None,
        size: str = "regular",
        ordering: Optional[str] = None,
        page: int = 1,
        page_size: int = 50,
    ) -> Dict[str, Any]:
        """List posture findings. GET /api/v3.5/findings/"""
        params: Dict[str, Any] = {"size": size, "page": page, "page_size": page_size}
        for key, value in (
            ("severity", severity),
            ("category", category),
            ("status", status),
            ("resolution", resolution),
            ("finding_type_uid", finding_type_uid),
            ("first_seen_gte", first_seen_gte),
            ("last_seen_gte", last_seen_gte),
            ("ordering", ordering),
        ):
            if value is not None:
                params[key] = value
        return await self._make_request(
            "GET", "findings/", params=params, api_version=API_VERSION
        )

    async def get_host_findings(
        self,
        host_id: int,
        severity: Optional[str] = None,
        category: Optional[str] = None,
        status: Optional[str] = None,
        resolution: Optional[str] = None,
        finding_type_uid: Optional[str] = None,
        last_seen_gte: Optional[str] = None,
        page: int = 1,
        page_size: int = 50,
    ) -> Dict[str, Any]:
        """Findings on one host. GET /api/v3.5/hosts/{host_id}/findings/

        This is the one that pairs with an investigation: it answers why a host
        was reachable, which a detection timeline cannot.

        NOTE: unlike /findings/, this endpoint does **not** accept `size`.
        Sending it returns 400 (probed live 2026-08-24) — the contract lists no
        `size` parameter here, and the API enforces that.

        It is also where the useful `pivot` lives: a *host-scoped* rendered
        Investigation Query. /findings/ is a tenant-wide view of a finding type
        and its pivot is frequently null, since there is no single host to scope
        a query to. Verified live on the same finding: null via /findings/,
        rendered and directly executable here.
        """
        params: Dict[str, Any] = {"page": page, "page_size": page_size}
        for key, value in (
            ("severity", severity),
            ("category", category),
            ("status", status),
            ("resolution", resolution),
            ("finding_type_uid", finding_type_uid),
            ("last_seen_gte", last_seen_gte),
        ):
            if value is not None:
                params[key] = value
        return await self._make_request(
            "GET", f"hosts/{host_id}/findings/", params=params, api_version=API_VERSION
        )

    async def get_finding_types(
        self,
        size: str = "regular",
        page: int = 1,
        page_size: int = 100,
    ) -> Dict[str, Any]:
        """Finding type catalogue. GET /api/v3.5/finding_types/

        Required, not optional. A findings list embeds only
        `FindingTypeSmallV3_5` — uid and name, nothing else — so **severity,
        category, remediation and compliance_frameworks are not obtainable from
        /findings/ at all** (confirmed live 2026-08-24: both severity and
        category came back null on every finding). Callers that need them must
        join on `finding_type.uid` against this catalogue.
        """
        return await self._make_request(
            "GET",
            "finding_types/",
            params={"size": size, "page": page, "page_size": page_size},
            api_version=API_VERSION,
        )

    async def get_finding_entities(
        self,
        finding_id: str,
        page: int = 1,
        page_size: int = 50,
    ) -> Dict[str, Any]:
        """Entities carrying one finding — blast radius of a single exposure.

        GET /api/v3.5/findings/{finding_id}/entities/
        """
        return await self._make_request(
            "GET",
            f"findings/{finding_id}/entities/",
            params={"page": page, "page_size": page_size},
            api_version=API_VERSION,
        )

    async def search_by_name(self, name: str, entity_type: Optional[str] = None) -> Dict[str, Any]:
        """Search entities by name."""
        if entity_type == "account":
            return await self.get_accounts(name=name)
        elif entity_type == "host":
            return await self.get_hosts(name=name)
        else:
            # Search both accounts and hosts
            accounts = await self.get_accounts(name=name)
            hosts = await self.get_hosts(name=name)
            return {
                "accounts": accounts.get("results", []),
                "hosts": hosts.get("results", [])
            }
