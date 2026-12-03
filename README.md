# wildfire.sh

A command-line client for the Palo Alto Networks WildFire API written in a single shell script file.
This community project is unaffiliated with Palo Alto Networks.

> WildFire credentials are required: a Strata Cloud Manager service account or a WildFire API key. See [Authentication](#authentication).

## Usage

```sh
$ ./wildfire.sh --help

wildfire.sh - A cli client for the Palo Alto Networks WildFire API

Usage:
    ./wildfire.sh [OPTIONS] COMMAND [COMMAND_ARGS]

Commands:
    get-verdict HASH            Get the verdict for a file hash (md5 or sha256 hexdigest)
    get-verdict --url URL       Get the verdict for a web page
    get-verdict --submit-and-wait [--timeout SECONDS] [--password PASSWORD] FILE
                                Submit FILE unless WildFire knows it, then wait for its
                                verdict. Gives up after --timeout seconds (default 3600).
    get-verdicts FILE           Get the verdicts for up to 500 hashes, one per line in FILE
    submit-file [--password PASSWORD] [--unless-verdict] FILE
                                Submit a file. --password decrypts an encrypted sample.
                                --unless-verdict prints the verdict instead of submitting a
                                file that WildFire already knows.
    submit-url URL              Submit a file hosted at a URL
    submit-link URL             Submit a web page
    submit-links FILE           Submit up to 1000 web pages, one URL per line in FILE
    get-sample HASH             Download the sample file for a hash
    get-pcap HASH [PLATFORM]    Download the packet capture of a malware sample, optionally
                                for one analysis platform number, such as 61
    get-report HASH [FORMAT]    Download the report for a hash as xml, pdf (default) or maec
    get-report --url URL        Print the JSON report for a web page
    get-webartifacts URL [TYPES]
                                Download the screenshots and files of a web page analysis as
                                a .tgz. TYPES: screenshot, download_files or both (default).
    get-test-file TYPE [PATH]   Download a test file of type pe, macos, apk or elf
    get-token                   Print an access token from the service account

Options:
     -h|--help                  Displays this help
     -V|--version               Displays the version
     -v|--verbose               Displays verbose output
    -nc|--no-colour             Disables colour output
    -cr|--cron                  Run silently unless we encounter an error
    -k |--api-key KEY           The WildFire API key. Alternative: WF_API_KEY environment variable.
    -r |--raw                   Provide raw XML output from API.
       --agent AGENT            API key type: pcc (Prisma Cloud Compute) or prismaaccessapi
                                (Prisma Access). Alternative: WF_AGENT.
       --region REGION          Regional cloud: eu, jp, sg, uk, ca, au, de, in, ch, pl, id,
                                tw, fr, qatar, kr, za, il, sa, it, es or br. Default: global.
                                Alternative: WF_REGION.

Authentication, the first one set is used:
    -k KEY                      API key (legacy)
    WF_ACCESS_TOKEN             Access token, for example from get-token. Lasts 15 minutes.
    WF_CLIENT_ID                Service account from Strata Cloud Manager, exchanged for an
    WF_CLIENT_SECRET            access token. Set WF_TSG_ID if the client ID does not
                                contain the tenant's TSG-ID.
    WF_API_KEY                  API key (legacy)

    To use one access token for several runs:
        export WF_ACCESS_TOKEN="$(./wildfire.sh get-token)"

Exit status of get-verdict and submit-file --unless-verdict:
    0  Benign
    1  Error (invalid hash, API or network failure)
    3  Malware, grayware, phishing or C2
    4  No verdict yet (pending, unknown, analysis error, just submitted, timed out),
       or a benign URL verdict that WildFire marks as no longer valid

    get-verdicts exits 3 if any hash is malicious, else 1 if any is invalid, else 4 if
    any has no verdict yet, else 0. get-report --url exits 4 when WildFire has no report
    for the exact URL. get-webartifacts exits 4 for a URL that WildFire never analysed.

    Options of a command go before its arguments.

Dependencies:
    - bash 3.2+
    - curl
    - sha256sum, shasum or openssl, for --submit-and-wait and --unless-verdict
```

## Authentication

Palo Alto Networks recommends token-based authentication with a Strata Cloud Manager service account. API keys still work, but the WildFire docs call them legacy and say they will be deprecated.

```sh
export WF_CLIENT_ID='name@<tsg_id>.iam.panserviceaccount.com'
export WF_CLIENT_SECRET='your-client-secret'
./wildfire.sh get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
```

The script reads the tenant's TSG-ID from the client ID. If your client ID has a different form, set `WF_TSG_ID` as well.

Each run exchanges the service account for an access token, an extra request of about a second. Several runs in a row can share one token for its 15 minutes:

```sh
export WF_ACCESS_TOKEN="$(./wildfire.sh get-token)"
```

If the API rejects a token and the service account is set, the script gets a new token and retries the request once. curl reads the client secret, the token and the API key from stdin, so none of them show up in the process list.

`get-verdict --submit-and-wait` can run for longer than a token lasts. With the service account set, the script renews the token as it goes. With only `WF_ACCESS_TOKEN` set, a wait longer than 15 minutes fails with error 401.

Prisma Cloud Compute and Prisma Access API keys also need their type, with `--agent pcc` or `--agent prismaaccessapi`, or in `WF_AGENT`.

## Regional clouds

The script calls the global cloud unless you pick one of the 21 regional clouds with `--region` or `WF_REGION`:

```sh
./wildfire.sh --region eu get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
```

URL analysis only runs in the global cloud. The docs warn that URL verdicts and reports from a regional cloud may differ.

## Features

- Formatted output & raw XML output
- Single file that needs only bash 3.2+ and curl, so it runs on stock macOS, Linux and Git Bash on Windows. The two meta commands also need `sha256sum`, `shasum` or `openssl`, which all three ship.
- Catches every HTTP error code listed in the WildFire API docs

### WildFire API coverage

The script implements 11 of the 13 resources in the [WildFire API reference](https://docs.paloaltonetworks.com/wildfire/u-v/wildfire-api/about-the-wildfire-api/wildfire-api-resources). The other two exist only on a WildFire appliance.

Submitting files and links:

- [x] `submit-file`: `/submit/file`
  - [x] `--password` decrypts an encrypted sample before analysis. WildFire tries it before its own list of passwords. Only the `maec` report says whether decryption worked, and WildFire gives a sample it cannot decrypt a benign verdict. The password goes on curl's command line, since it protects a sample, not an account.
- [x] `submit-url`: `/submit/url` submits a file hosted at a URL. Cloud only.
- [x] `submit-link`: `/submit/link` submits a web page
- [x] `submit-links`: `/submit/links` submits up to 1000 web pages from a text file, one URL per line. The API needs `panlnk` as the first line. The script uploads a copy of the file with that line, without blank lines, and with `\n` line breaks.
- [ ] `submit-local-verdict-change`: `/submit/local-verdict-change` overrides the verdict of a sample. Appliance only.

Getting verdicts, samples and reports:

- [x] `get-verdict`: `/get/verdict`
  - [x] `--url` gets the verdict of a web page. For a URL it has not analysed, WildFire sends the verdict of a parent URL and marks it as no longer valid. The script exits 4 for such a verdict when it is benign.
- [x] `get-verdicts`: `/get/verdicts` returns verdicts for up to 500 hashes in one request, which uses less of the daily query quota than one `get-verdict` per hash. The script uploads a copy of the list without blank lines and with `\n` line breaks, so a list saved on Windows works too.
- [ ] `get-verdicts-changed`: `/get/verdicts/changed` lists samples whose verdict changed since a date, at most 30 days back. Appliance only.
- [x] `get-sample`: `/get/sample`
- [x] `get-pcap`: `/get/pcap` downloads the packet capture of a malware sample, optionally for one analysis platform. Packet captures exist for 90 days after the analysis.
- [x] `get-report`: `/get/report`
  - [x] `--url` prints the JSON report of a web page. It exits 4 when the report is empty, or is a best match for another URL.
- [x] `get-webartifacts`: `/get/webartifacts` downloads the screenshots and downloaded files of a URL analysis as a `.tgz`. Cloud only. Not every analysed page has artifacts: for those the API answers 404. For a URL that WildFire never analysed it sends an empty file, which the script deletes before it exits 4.
- [x] `get-test-file`: `/test/pe`, `/test/macos`, `/test/apk` and `/test/elf`. Cloud only, and needs no credentials.

Cloud only resources do not exist on a WildFire appliance. Appliance only resources need the appliance support listed below.

### Authentication and endpoints

- [x] API key in the `apikey` form field, from `-k` or `WF_API_KEY`. The docs now call this method legacy and say it will be deprecated.
- [x] Token-based authentication, the method the docs recommend. The script exchanges a service account for a Bearer token on the first request, replaces it 60 seconds before it expires, and retries once with a new token after a 401. `get-token` prints a token for `WF_ACCESS_TOKEN`.
- [x] `agent` form field for Prisma Cloud Compute (`pcc`) and Prisma Access (`prismaaccessapi`) API keys, from `--agent` or `WF_AGENT`. Untested against such a key: the tests only check that the script leaves it out with an access token, and that the API ignores it for an ordinary API key.
- [x] Regional clouds, from `--region` or `WF_REGION`. The docs list 21 besides the global one, such as `https://eu.wildfire.paloaltonetworks.com/publicapi`.
- [ ] WildFire appliance, at `https://<wf-appliance>/publicapi`. An appliance takes only the API keys it generates, and uses a private TLS certificate.

### Meta commands

Both commands hash the file locally with `sha256sum`, `shasum` or `openssl`, and ask for its verdict first. They submit the file only when WildFire has never seen it (verdict -102), as the docs' best practices advise.

- [x] `submit-file --unless-verdict FILE` prints the verdict of a known file and exits with the `get-verdict` status. After a submission it exits 4.
- [x] `get-verdict --submit-and-wait FILE` submits an unknown file, then polls until the verdict is in and exits with its status.
  - The first check comes 5 minutes after the submission, as the docs advise. After that it checks every minute until 15 minutes in, then every 5 minutes.
  - It gives up after an hour, or after `--timeout SECONDS`, and exits 4.
  - A sample that never finishes costs about 21 of the 1,050 daily queries.
  - A check that fails with a network error or a 5xx answer is tried again at the next check. Three failed checks in a row end the wait with exit 1.

## Installation

Each [release](https://github.com/vanhecke/wildfire-client/releases) has `wildfire.sh` as its only asset. The script needs bash 3.2 or later and `curl` in your `PATH`.

```sh
curl -fsSLO https://github.com/vanhecke/wildfire-client/releases/latest/download/wildfire.sh
chmod +x wildfire.sh
./wildfire.sh --version
```

To pin a version, replace `latest/download` in the URL with `download/v1.0.0`.

The same file is in the GitHub container registry as an OCI artifact, for tools that pull from a registry:

```sh
oras pull ghcr.io/vanhecke/wildfire-client:1.0.0
```

### Windows (scoop)

Git for Windows provides bash and curl.

```cmd
scoop install git
curl.exe -fsSLO https://github.com/vanhecke/wildfire-client/releases/latest/download/wildfire.sh
```

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.

The tests call the live WildFire API, for successful calls and for the errors it returns. They read credentials from the environment, or from a `.env` file in the repository root when the environment has none:

```sh
git submodule update --init
cat > .env <<'EOF'
WF_API_KEY=your-key
WF_CLIENT_ID=name@<tsg_id>.iam.panserviceaccount.com
WF_CLIENT_SECRET=your-client-secret
EOF
./test/bats/bin/bats test/test.bats
```

With a service account, the suite fetches one access token and shares it between the tests. Without one, the tests use `WF_API_KEY`, and the tests written for the service account skip.

A run submits about 17 samples and links and makes about 80 queries, against a daily quota of 150 uploads and 1,050 queries. The slow tests add 3 samples and about 60 queries.

The tests tagged `offline` check argument handling and the script's helpers without calling the WildFire API or fetching an access token, so they need no network. On macOS, put `/bin` first in `PATH` to run them on bash 3.2:

```sh
PATH=/bin:$PATH ./test/bats/bin/bats --filter-tags offline test/test.bats
```

The slow tests submit new samples and wait for WildFire to analyse them, which takes 15 to 20 minutes. They cover a full `--submit-and-wait`, packet captures, and password decryption, and need `zip`. They skip unless `WF_SLOW_TESTS` is set:

```sh
WF_SLOW_TESTS=1 ./test/bats/bin/bats --filter-tags slow test/test.bats
```

### Releasing

1. Set `script_version` in `wildfire.sh` to the new version, and add a section for it at the top of `CHANGELOG.md`. An offline test fails until both match.
2. Merge the change to `main`.
3. Tag the merge commit and push the tag:

   ```sh
   git tag -a v1.1.0 -m 'wildfire.sh 1.1.0'
   git push origin v1.1.0
   ```

The release workflow checks that the tag matches `script_version`, and runs shellcheck, shfmt and the offline tests. It then pushes `wildfire.sh` to `ghcr.io/vanhecke/wildfire-client` under the version and `latest`, and creates the GitHub release with the version's CHANGELOG section as its notes and `wildfire.sh` as its asset.

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details. Parts of `wildfire.sh` come from [bash-script-template](https://github.com/ralish/bash-script-template), also MIT licensed, copyright Samuel Leslie. The script carries both notices, so a copy of the file on its own stays compliant.

## Resources

- [WildFire](https://www.paloaltonetworks.com/network-security/advanced-wildfire)
- [WildFire API Docs](https://docs.paloaltonetworks.com/wildfire/u-v/wildfire-api/about-the-wildfire-api)
- [bash-script-template](https://github.com/ralish/bash-script-template)
- [ShellCheck](https://www.shellcheck.net/)

## Contact

For questions or feedback, please create a GitHub issue.
