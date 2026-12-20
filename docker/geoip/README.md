# Embedded GeoIP database

The appliance image embeds the DB-IP Lite country database distributed by
[ip-location-db](https://github.com/sapics/ip-location-db) as
`/etc/waf/geoip/ip-country.mmdb`, so country-based GeoIP policies work out of
the box without a runtime bind mount.

## Source and license

- Upstream file: `dbip-country.mmdb` from ip-location-db (DB-IP Lite Country,
  IPv4 and IPv6).
- Default URL: `https://github.com/sapics/ip-location-db/releases/download/latest/dbip-country.mmdb`
- License: [Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/),
  by [DB-IP](https://db-ip.com/).
- Required attribution: **IP Geolocation by DB-IP (https://db-ip.com)**.

The attribution and license text is installed in the runtime image at
`/usr/share/doc/0waf/geoip-NOTICE.txt` and must be retained when distributing
the image.

The `.mmdb` binary is never committed to Git or sent in the Docker build
context (`*.mmdb` is ignored). The binary MMDB metadata still contains the
`MaxMind.com` format marker required by libmaxminddb; that is a file-format
marker, not MaxMind data, and the database contents are DB-IP Lite.

## Build-time download and verification

`docker/Dockerfile` downloads the database in its independent
`geoip-builder` stage, then verifies it before copying it into the runtime
image:

- `ARG GEOIP_DB_URL` — download location (defaults to the ip-location-db
  `latest` release URL above).
- `ARG GEOIP_DB_SHA256` — pinned SHA-256; `sha256sum -c` must pass or the
  build fails.
- The file must be non-empty, must contain the MMDB `MaxMind.com` metadata
  marker, and must carry the `ip-location-db - dbip-country` description.
- The runtime image installs the file as
  `/etc/waf/geoip/ip-country.mmdb` with mode `0640`, owner `root:waf`.

Current pinned snapshot (verified on 2026-12-20):

| Field | Value |
| --- | --- |
| File | `dbip-country.mmdb` |
| Size | `8365874` bytes |
| SHA-256 | `90870db29d500078c1ae3691160f538bbeab329208c97dc9c0de8d43550ef01d` |
| MMDB build | `2026-12-11T11:15:50Z` (`build_epoch 1796987750`) |
| MMDB description | `ip-location-db - dbip-country` |

The hash above matches the upstream checksum asset
`https://github.com/sapics/ip-location-db/releases/download/checksum/dbip-country.mmdb.sha256`.
The upstream `latest` release is refreshed periodically; when it changes,
unpinned builds fail on the SHA-256 check until the pinned values are updated.

## Updating the database

1. Download the new `dbip-country.mmdb` to a temporary directory (do not add
   it to the repository).
2. Verify it is a non-empty MMDB file (contains the `MaxMind.com` metadata
   marker and the `ip-location-db - dbip-country` description), compute its
   SHA-256 (for example with `sha256sum`), and check the MMDB build date
   (`build_epoch`) if you want to record the upstream snapshot.
3. Update `ARG GEOIP_DB_SHA256` in `docker/Dockerfile`, plus the version,
   SHA-256, and hash references in `docker/geoip/NOTICE.txt` and this README.
4. Rebuild the appliance image and run `scripts/e2e-geoip.py` and the Go
   test suite (`go test -count=1 ./...`).

## Runtime override

- `WAF_GEOIP_DB` unset or empty uses the embedded
  `/etc/waf/geoip/ip-country.mmdb`.
- `WAF_GEOIP_DB=/path/to/other.mmdb` overrides the database path (typically a
  mounted user-supplied `.mmdb`).
- `WAF_GEOIP_DB=off` (also `false`, `disabled`, or `none`) disables GeoIP
  while leaving the embedded file in place.

The NGINX module only reads `country.iso_code`. Any MaxMind-compatible Country
or City MMDB whose records expose `country.iso_code` can be used as an
override.

When upgrading an existing container named volume that mounted `/etc/waf`, the
new `ip-country.mmdb` may not be copied into an already-initialized volume.
Copy it from the new image, set `WAF_GEOIP_DB` to a mounted database, or use
`WAF_GEOIP_DB=off` as needed.
