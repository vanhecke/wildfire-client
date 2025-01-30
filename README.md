# wildfire.sh.

A command-line client for the Palo Alto Networks WildFire API written in a single file bash script.
This community project is unaffiliated with Palo Alto Networks.

> A **WildFire API Key** is required for this script to run.

## Usage

```sh
$ ./wildfire.sh --help

wildfire.sh - A cli client for the Palo Alto Networks WildFire API

Usage:
    ./wildfire.sh [OPTIONS] [COMMAND] [COMMAND_ARGS]

Commands:
    get-verdict [HASH]          Get the verdict for a file hash (sha256, md5)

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

## Installation

- Download the wildfire.sh file.
- Make sure `curl` and `yq` are available and in your $PATH.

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
