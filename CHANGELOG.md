# Changelog

Each release of `wildfire.sh` gets a section here, newest first. Versions follow [Semantic Versioning](https://semver.org/): the command line, the output formats and the exit statuses are the public interface.

## 1.0.0 - 2026-12-03

The first release. `wildfire.sh` is a single bash script that needs only bash 3.2 or later and curl.

Commands, covering 11 of the 13 resources in the WildFire API reference. The other two exist only on a WildFire appliance.

- `get-verdict` for a hash, or for a web page with `--url`
- `get-verdict --submit-and-wait` submits a file WildFire has never seen, then polls until its verdict is in
- `get-verdicts` for up to 500 hashes in one request
- `submit-file`, with `--password` for encrypted samples, and `--unless-verdict` to skip files WildFire already knows
- `submit-url`, `submit-link` and `submit-links`, the last for up to 1000 web pages
- `get-sample`, `get-pcap`, `get-report` (xml, pdf, maec, or the JSON report of a web page with `--url`) and `get-webartifacts`
- `get-test-file` for the pe, macos, apk and elf test files
- `get-token` prints an access token from a Strata Cloud Manager service account

Options and behaviour:

- Token authentication with a service account, renewed before it expires. API keys still work through `-k` or `WF_API_KEY`.
- `--agent` for Prisma Cloud Compute and Prisma Access API keys
- `--region` for the 21 regional clouds
- `--raw` prints the API's XML
- `--version` prints the version
- Exit status 3 for a malicious verdict and 4 for no verdict yet, so scripts can branch on the result
- Secrets reach curl on stdin, so they stay out of the process list
