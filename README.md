# wildfire.sh

A command-line client for the Palo Alto Networks WildFire API written in a single shell script file.
This community project is unaffiliated with Palo Alto Networks.

> A **WildFire API Key** is required for this script to run.

## Usage

```sh
$ ./wildfire.sh --help

wildfire.sh - A cli client for the Palo Alto Networks WildFire API

Usage:
    ./wildfire.sh [OPTIONS] [COMMAND] [COMMAND_ARGS]

Commands:
    get-verdict [HASH]          Get the verdict for a file hash (md5 or sha256 hexdigest)
    submit-file [FILE_PATH]     Submit a file to the WildFire API
    get-sample [HASH]           Get the sample file for a given hash
    get-test-file [TYPE]        Get a test file of the specified type [pe, macos, apk, elf]
    get-report [HASH] [FORMAT]  Get the report for a file hash in the specified format [xml, pdf, maec]

Options:
     -h|--help                  Displays this help
     -v|--verbose               Displays verbose output
    -nc|--no-colour             Disables colour output
    -cr|--cron                  Run silently unless we encounter an error
    -k |--api-key [KEY]         The WildFire API key. Alternative: WF_API_KEY environment variable.
    -r |--raw                   Provide raw XML output from API.

Dependancies:
    - curl
    - yq
```

## Features

- Formatted output & raw XML output
- Single file with only curl and yq as a dependancy. (yq when not using --raw xml output)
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
- [ ] Catches documented HTTP API Errors

## Installation

- Download the wildfire.sh file from `main` branch.
- Make sure `curl` and `yq` are available and in your $PATH.

### Windows (scoop)

```cmd
scoop install git yq
curl.exe -o wildfire.sh 
```


## Contributing

Contributions are welcome! Please open an issue or submit a pull request.

## License

This project is licensed under the ISC License. See the [LICENSE](LICENSE) file for details.

## Resources

- [WildFire](https://www.paloaltonetworks.com/network-security/advanced-wildfire)
- [WildFire API Docs](https://docs.paloaltonetworks.com/wildfire/u-v/wildfire-api/about-the-wildfire-api)
- [bash-script-template](https://github.com/ralish/bash-script-template)
- [ShellCheck](https://www.shellcheck.net/)

## Contact

For questions or feedback, please create a GitHub issue.
