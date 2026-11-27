# RigCheck security scan: prints one JSON object. Read-only, no admin needed.
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
# TODO(wave 1): fill in. Shape: see Part / Security in src/spec.rs.
@{ security = @{ checked = $false } } | ConvertTo-Json -Depth 6
