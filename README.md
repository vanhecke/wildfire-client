# wildfire.sh

A command-line client for the Palo Alto Networks WildFire API written in a single shell script file.
This community project is unaffiliated with Palo Alto Networks.

> A **WildFire API Key** is required for this script to run.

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

Options:
     -h|--help                  Displays this help
     -v|--verbose               Displays verbose output
    -nc|--no-colour             Disables colour output
    -cr|--cron                  Run silently unless we encounter an error
    -k |--api-key KEY           The WildFire API key. Alternative: WF_API_KEY environment variable.
    -r |--raw                   Provide raw XML output from API.

Exit status of get-verdict:
    0  Benign
    1  Error (invalid hash, API or network failure)
    3  Malware, grayware, phishing or C2
    4  No verdict yet (pending, unknown, analysis error)

Dependencies:
    - bash 3.2+
    - curl
```

## Features

- Formatted output & raw XML output
- Single file that needs only bash 3.2+ and curl, so it runs on stock macOS, Linux and Git Bash on Windows
- WildFire API endpoints implemented
  - [x] `get-verdict`
  - [ ] `get-verdicts`
  - [ ] `get-verdicts-changed`
  - [x] `get-sample`
  - [ ] `get-pcap`
  - [x] `get-report`
  - [x] `get-test-file`
  - [ ] `get-webartifacts`
  - [x] `submit-file`
  - [x] `submit-url`
  - [ ] `submit-link`
  - [ ] `submit-links`
  - [ ] `submit-local-verdict-change`
- Meta commands that provide extra logic
  - [ ] Submit file unless `get-verdict` already returns result: `submit-file --unless-verdict [file.exe]`
  - [ ] Get a result, if required `submit-file` and poll `get-verdict` until scan is complete: `get-verdict --submit-and-wait [file.exe]`
- [ ] Support pcc and prismaaccessapi keys
- [x] Catches documented HTTP API Errors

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

The tests call the live WildFire API. They read the key from `WF_API_KEY` or from a `.env` file in the repository root:

```sh
git submodule update --init
echo 'WF_API_KEY=your-key' > .env
./test/bats/bin/bats test/test.bats
```

## License

This project is licensed under the ISC License. See the [LICENSE](LICENSE) file for details.

## Resources

- [WildFire](https://www.paloaltonetworks.com/network-security/advanced-wildfire)
- [WildFire API Docs](https://docs.paloaltonetworks.com/wildfire/u-v/wildfire-api/about-the-wildfire-api)
- [bash-script-template](https://github.com/ralish/bash-script-template)
- [ShellCheck](https://www.shellcheck.net/)

## Contact

For questions or feedback, please create a GitHub issue.
