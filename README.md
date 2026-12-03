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
    submit-file FILE_PATH       Submit a file to the WildFire API
    get-sample HASH             Download the sample file for a hash
    get-test-file TYPE [PATH]   Download a test file of type pe, macos, apk or elf
    get-report HASH [FORMAT]    Download the report for a hash as xml, pdf (default) or maec
    submit-url URL              Submit a URL to the WildFire API
    get-token                   Print an access token from the service account

Options:
     -h|--help                  Displays this help
     -v|--verbose               Displays verbose output
    -nc|--no-colour             Disables colour output
    -cr|--cron                  Run silently unless we encounter an error
    -k |--api-key KEY           The WildFire API key. Alternative: WF_API_KEY environment variable.
    -r |--raw                   Provide raw XML output from API.

Authentication, the first one set is used:
    -k KEY                      API key (legacy)
    WF_ACCESS_TOKEN             Access token, for example from get-token. Lasts 15 minutes.
    WF_CLIENT_ID                Service account from Strata Cloud Manager, exchanged for an
    WF_CLIENT_SECRET            access token. Set WF_TSG_ID if the client ID does not
                                contain the tenant's TSG-ID.
    WF_API_KEY                  API key (legacy)

    To use one access token for several runs:
        export WF_ACCESS_TOKEN="$(./wildfire.sh get-token)"

Exit status of get-verdict:
    0  Benign
    1  Error (invalid hash, API or network failure)
    3  Malware, grayware, phishing or C2
    4  No verdict yet (pending, unknown, analysis error)

Dependencies:
    - bash 3.2+
    - curl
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

## Features

- Formatted output & raw XML output
- Single file that needs only bash 3.2+ and curl, so it runs on stock macOS, Linux and Git Bash on Windows
- Catches every HTTP error code listed in the WildFire API docs

### WildFire API coverage

The script implements 6 of the 13 resources in the [WildFire API reference](https://docs.paloaltonetworks.com/wildfire/u-v/wildfire-api/about-the-wildfire-api/wildfire-api-resources).

Submitting files and links:

- [x] `submit-file`: `/submit/file`
  - [ ] `password` parameter, so WildFire can decrypt an encrypted sample before analysis. Only the `maec` report says whether decryption worked.
- [x] `submit-url`: `/submit/url` submits a file hosted at a URL. Cloud only.
- [ ] `submit-link`: `/submit/link` submits a website URL
- [ ] `submit-links`: `/submit/links` submits up to 1000 website URLs from a text file whose first line is `panlnk`
- [ ] `submit-local-verdict-change`: `/submit/local-verdict-change` overrides the verdict of a sample. Appliance only.

Getting verdicts, samples and reports:

- [x] `get-verdict`: `/get/verdict`
  - [ ] `url` parameter, for the verdict of a web page
- [ ] `get-verdicts`: `/get/verdicts` returns verdicts for up to 500 hashes in one request, which uses less of the daily query quota than one `get-verdict` per hash
- [ ] `get-verdicts-changed`: `/get/verdicts/changed` lists samples whose verdict changed since a date, at most 30 days back. Appliance only.
- [x] `get-sample`: `/get/sample`
- [ ] `get-pcap`: `/get/pcap` downloads the packet capture of a malware sample, optionally for one analysis `platform`
- [x] `get-report`: `/get/report`
  - [ ] `url` parameter, for the JSON report of a web page
- [ ] `get-webartifacts`: `/get/webartifacts` downloads the screenshots and downloaded files of a URL analysis as a `.tgz`. Cloud only.
- [x] `get-test-file`: `/test/pe`, `/test/macos`, `/test/apk` and `/test/elf`. Cloud only, and needs no credentials.

Cloud only resources do not exist on a WildFire appliance. Appliance only resources need the appliance support listed below.

### Authentication and endpoints

- [x] API key in the `apikey` form field, from `-k` or `WF_API_KEY`. The docs now call this method legacy and say it will be deprecated.
- [x] Token-based authentication, the method the docs recommend. The script exchanges a service account for a Bearer token on the first request, replaces it 60 seconds before it expires, and retries once with a new token after a 401. `get-token` prints a token for `WF_ACCESS_TOKEN`.
- [ ] `agent` form field for Prisma Cloud Compute (`pcc`) and Prisma Access (`prismaaccessapi`) API keys
- [ ] Regional clouds. The script always calls the global cloud at `https://wildfire.paloaltonetworks.com/publicapi`. The docs list 21 regional ones, such as `https://eu.wildfire.paloaltonetworks.com/publicapi`.
- [ ] WildFire appliance, at `https://<wf-appliance>/publicapi`

### Meta commands

- [ ] Submit file unless `get-verdict` already returns result: `submit-file --unless-verdict [file.exe]`
- [ ] Get a result, if required `submit-file` and poll `get-verdict` until scan is complete: `get-verdict --submit-and-wait [file.exe]`. The docs advise waiting at least 5 minutes after a submission before asking for a verdict or report.

## Installation

- Download the wildfire.sh file from `main` branch.
- Make sure `curl` is available in your $PATH.

### Windows (scoop)

Git for Windows provides bash and curl.

```cmd
scoop install git
curl.exe -o wildfire.sh https://raw.githubusercontent.com/vanhecke/wildfire-client/main/wildfire.sh
```

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.

The tests call the live WildFire API. They read credentials from the environment, or from a `.env` file in the repository root when the environment has none:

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

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details. Parts of `wildfire.sh` come from [bash-script-template](https://github.com/ralish/bash-script-template), also MIT licensed, copyright Samuel Leslie. The script carries both notices, so a copy of the file on its own stays compliant.

## Resources

- [WildFire](https://www.paloaltonetworks.com/network-security/advanced-wildfire)
- [WildFire API Docs](https://docs.paloaltonetworks.com/wildfire/u-v/wildfire-api/about-the-wildfire-api)
- [bash-script-template](https://github.com/ralish/bash-script-template)
- [ShellCheck](https://www.shellcheck.net/)

## Contact

For questions or feedback, please create a GitHub issue.
