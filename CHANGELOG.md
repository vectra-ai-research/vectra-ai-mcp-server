# Changelog

## Unreleased

### Added
- `get_detection_context`: the EDR process context Vectra attached to a detection, plus the summary of key entities. On API v3.5 the process context is no longer on the detection resource; it is on the detection's events at `size=regular` or larger, which no existing tool requested. The tool groups repeated processes into distinct binaries (name, SHA-256, path, account, count, time range, parent process IDs) and caps the raw list.

## 1.1.0-rc.2

Supersedes 1.1.0-rc.1, which was published before the sign-in retry and the image build fix below. Everything listed under 1.1.0-rc.2 is in this release.

### Added
- Investigate submission pacing: `run_investigation` paces submissions at up to 5 per minute. If a slot is within 45 seconds the server waits, otherwise it returns `rate_limited: true` with `retry_after_seconds` and `source`.
- General request pacing for Vectra API calls, with one automatic retry on a 429.
- New tools: `list_hosts`, `list_investigation_tables`, `list_investigation_schemas`, `get_table_schema`.
- `list_groups` parameters `limit` (default 50) and `include_members`; `list_platform_users` parameter `limit` (default 50). Both report `total_matching`.
- Sign-in (OAuth token) requests that Vectra rejects for rate are retried once after the wait Vectra gives. If they are still refused, the call fails fast with the number of seconds to wait, and no further token requests are sent until that time has passed.

### Changed
- All calls use API v3.5. The version is owned by the server; any configured `api_version` is ignored with a warning.
- Rate-limit and request-timeout settings are not written to saved profiles. Leave them unset unless you must hold a tenant below the built-in pacing.
- Detection records use v3.5 field names (`detection_type`, `category`).
- The detection list tools no longer exclude fields by default and request `size=detailed`.
- `list_groups` omits member lists by default and reports `member_count`.

### Fixed
- Detection list tools returned empty results on v3.5.
- A failure on the first page of a paginated request is now raised instead of returning an empty list.
- `lookup_entity_info_by_name` raised KeyError on v3.5.
- `get_detection_summary` showed a null name.
- `is_triaged` and `entity_type` were null in `list_detections_with_basic_info`.

### Deprecated
- `mark_detection_fixed` is not supported on API v3.5. Use `close_detections` and `reopen_detections`.

### Known limitations
- Notes created with `create_entity_note` cannot be deleted through the server.
- An external reference ID cannot be reset to `null` once set.
