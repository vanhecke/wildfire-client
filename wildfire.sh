#!/usr/bin/env bash

# A cli client for the Palo Alto Networks WildFire API
#
# Portability: this script must run on bash 3.2 (stock macOS /bin/bash).
# Avoid [[ -v ]], declare -A, mapfile, ${var,,} and expanding an empty
# "${array[@]}" while nounset is on.

# https://github.com/vanhecke/wildfire-client
#
# The script setup, error traps, cron mode and output helpers come from
# bash-script-template: https://github.com/ralish/bash-script-template
#
# MIT License
#
# Copyright (c) 2025 Joris Vanhecke
# Copyright (c) Samuel Leslie (parts of wildfire.sh, from bash-script-template)
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

# Enable xtrace if the DEBUG environment variable is set
if [[ ${DEBUG-} =~ ^(1|yes|true)$ ]]; then
    set -o xtrace # Trace the execution of the script (debug)
fi

# Only enable these shell behaviours if we're not being sourced
# Approach via: https://stackoverflow.com/a/28776166/8787985
if ! (return 0 2>/dev/null); then
    # A better class of script...
    set -o errexit  # Exit on most errors (see the manual)
    set -o nounset  # Disallow expansion of unset variables
    set -o pipefail # Use last non-zero exit code in a pipeline
fi

# Enable errtrace or the error trap handler will not work as expected
set -o errtrace # Ensure the error trap handler is inherited

# The release version, following semantic versioning. CHANGELOG.md has a section
# for each version, and the release workflow checks that the tag matches it.
readonly script_version='1.0.0'

readonly global_api_url='https://wildfire.paloaltonetworks.com/publicapi'
readonly auth_url='https://auth.apps.paloaltonetworks.com/am/oauth2/access_token'

# Regional clouds, each at https://<region>.wildfire.paloaltonetworks.com
readonly regions='eu jp sg uk ca au de in ch pl id tw fr qatar kr za il sa it es br'

# Seconds before it expires that an access token from the service account gets
# replaced. Covers clock differences with the server and slow requests.
readonly token_margin=60

# Polling for get-verdict --submit-and-wait, in seconds. The docs advise waiting
# at least 5 minutes after a submission, and say dynamic analysis can take up to
# 15 minutes. Checks come every wait_fast seconds until wait_fast_until seconds
# after the submission, then every wait_slow seconds, to spare the query quota.
readonly wait_first=300 wait_fast=60 wait_fast_until=900 wait_slow=300
readonly wait_timeout=3600

readonly commands='get-verdict get-verdicts submit-file submit-url submit-link submit-links get-sample get-pcap get-report get-webartifacts get-test-file get-token'

# Globals that options and helpers set. Bash imports environment variables as
# shell variables, so without this an exported temp_file would name a file for
# the exit trap to remove, and an exported api_key would act as -k.
verbose='' no_colour='' cron='' raw_output='' api_key='' agent='' region=''
auth_mode='' token_source='' access_token='' temp_file=''

# DESC: Handler for unexpected errors
# ARGS: $1 (optional): Exit code (defaults to 1)
# OUTS: None
# RETS: None
function script_trap_err() {
    local exit_code=1

    # Disable the error trap handler to prevent potential recursion
    trap - ERR

    # Consider any further errors non-fatal to ensure we run to completion
    set +o errexit
    set +o pipefail

    # Validate any provided exit code
    if [[ ${1-} =~ ^[0-9]+$ ]]; then
        exit_code="$1"
    fi

    # Output debug data if in Cron mode
    if [[ -n ${cron-} ]]; then
        # Restore original file output descriptors
        if [[ -n ${script_output-} ]]; then
            exec 1>&3 2>&4
        fi

        # Print basic debugging information
        printf '%b\n' "${ta_none-}"
        printf '***** Abnormal termination of script *****\n'
        printf 'Script Path:            %s\n' "$script_path"
        printf 'Script Parameters:      %s\n' "$script_params"
        printf 'Script Exit Code:       %s\n' "$exit_code"

        # Print the script log if we have it. It's possible we may not if we
        # failed before we even called cron_init(). This can happen if bad
        # parameters were passed to the script so we bailed out very early.
        if [[ -n ${script_output-} ]]; then
            # shellcheck disable=SC2312
            printf 'Script Output:\n\n%s' "$(cat "$script_output")"
        else
            printf 'Script Output:          None (failed before log init)\n'
        fi
    fi

    # Exit with failure status
    exit "$exit_code"
}

# DESC: Handler for exiting the script
# ARGS: None
# OUTS: None
# RETS: None
function script_trap_exit() {
    # Remove Cron mode script log
    if [[ -n ${cron-} && -f ${script_output-} ]]; then
        rm "$script_output"
    fi

    # Remove the links file that submit-links wrote with a panlnk header
    if [[ -n ${temp_file-} && -f $temp_file ]]; then
        rm -f "$temp_file"
    fi

    # Restore terminal colours
    printf '%b' "${ta_none-}"
}

# DESC: Exit script with the given message
# ARGS: $1 (required): Message to print on exit
#       $2 (optional): Exit code (defaults to 0)
# OUTS: None
# RETS: None
# NOTE: The convention used in this script for exit codes is:
#       0: Normal exit
#       1: Abnormal exit due to external error
#       2: Abnormal exit due to script error
#       Commands that report verdicts also exit 3 or 4, see script_usage().
#       Messages for a non-zero exit code go to stderr.
function script_exit() {
    if [[ $# -eq 1 ]]; then
        printf '%s\n' "$1"
        exit 0
    fi

    if [[ ${2-} =~ ^[0-9]+$ ]]; then
        # If we've been provided a non-zero exit code run the error trap
        if [[ $2 -ne 0 ]]; then
            printf '%b\n' "$1" >&2
            script_trap_err "$2"
        else
            printf '%b\n' "$1"
            exit 0
        fi
    fi

    script_exit 'Missing required argument to script_exit()!' 2
}

# DESC: Generic script initialisation
# ARGS: $@ (optional): Arguments provided to the script
# OUTS: $script_path: The full path to the script
#       $script_name: The file name of the script
#       $script_params: The original parameters provided to the script
# RETS: None
# NOTE: $script_path only contains the path that was used to call the script
#       and will not resolve any symlinks which may be present in the path.
function script_init() {
    readonly script_params="$*"
    readonly script_path="${BASH_SOURCE[0]}"
    script_name="$(basename "$script_path")"
    readonly script_name
}

# DESC: Initialise colour variables
# ARGS: None
# OUTS: Read-only variables with ANSI control codes, empty when colour is off
# RETS: None
# NOTE: Colour is off with --no-colour, or when stdout is not a terminal so
#       piped output stays free of escape codes.
function colour_init() {
    ta_bold='' ta_none='' fg_red='' fg_green='' fg_yellow='' fg_blue='' fg_magenta=''
    if [[ -z ${no_colour-} && -t 1 ]]; then
        ta_bold="$(tput bold 2>/dev/null || true)"
        ta_none="$(tput sgr0 2>/dev/null || true)"
        fg_red="$(tput setaf 1 2>/dev/null || true)"
        fg_green="$(tput setaf 2 2>/dev/null || true)"
        fg_yellow="$(tput setaf 3 2>/dev/null || true)"
        fg_blue="$(tput setaf 4 2>/dev/null || true)"
        fg_magenta="$(tput setaf 5 2>/dev/null || true)"
    fi
    readonly ta_bold ta_none fg_red fg_green fg_yellow fg_blue fg_magenta
}

# DESC: Initialise Cron mode
# ARGS: None
# OUTS: $script_output: Path to the file stdout & stderr was redirected to
# RETS: None
function cron_init() {
    if [[ -n ${cron-} ]]; then
        # Redirect all output to a temporary file
        script_output="$(mktemp "${TMPDIR:-/tmp}/$script_name.XXXXXX")"
        readonly script_output
        exec 3>&1 4>&2 1>"$script_output" 2>&1
    fi
}

# DESC: Pretty print the provided string
# ARGS: $1 (required): Message to print
#       $2 (optional): Colour to print the message with (defaults to green).
#                      Pass '' to print without colour.
#       $3 (optional): Set to any value to not append a new line to the message
# OUTS: None
# RETS: None
function pretty_print() {
    printf '%b%s%b' "${2-$fg_green}" "$1" "$ta_none"
    if [[ -z ${3-} ]]; then
        printf '\n'
    fi
}

# DESC: Only pretty_print() the provided string if verbose mode is enabled
# ARGS: $@ (required): Passed through to pretty_print() function
# OUTS: None
# RETS: None
# NOTE: Prints to stderr, so stdout holds only the command's output, such as
#       the XML from --raw or the token from get-token.
function verbose_print() {
    if [[ -n ${verbose-} ]]; then
        pretty_print "$@" >&2
    fi
}

# DESC: Print a note to stderr that explains a non-zero exit that is not an
#       error, such as exit 4 for "no result yet"
# ARGS: $1 (required): The note
# OUTS: None
# RETS: None
# NOTE: In Cron mode stderr goes to the script log, which is removed on exit,
#       so the note goes to the original stderr instead.
function print_note() {
    if [[ -n ${cron-} && -n ${script_output-} ]]; then
        printf '%s\n' "$1" >&4
    else
        printf '%s\n' "$1" >&2
    fi
}

# DESC: Exit with an error if a command got more arguments than it takes
# ARGS: $1 (required): The command, e.g. get-report
#       $2 (required): The most arguments it takes after its options
#       $@ (optional): The arguments left after its options
# OUTS: None
# RETS: None
# NOTE: Options go before a command's arguments. One after them would
#       otherwise be ignored: submit-file FILE --password P would upload the
#       file without the password.
function check_arguments() {
    local command="$1" max="$2"
    shift 2
    if [[ $# -le $max ]]; then
        return 0
    fi
    shift "$max"
    if [[ $1 == -* ]]; then
        script_exit "Put options before the arguments of $command: $1" 1
    fi
    script_exit "Too many arguments for $command: $1" 1
}

# DESC: Exit with an error if a binary is not in the search path
# ARGS: $1 (required): Name of the binary to test for existence
# OUTS: None
# RETS: None
function check_binary() {
    if ! command -v "$1" >/dev/null 2>&1; then
        script_exit "Missing dependency: Couldn't locate $1." 1
    fi
    verbose_print "Found dependency: $1"
}

# DESC: Exit with an error unless an option is followed by a value
# ARGS: $1 (required): The option, e.g. --region
#       $2 (required): The number of arguments left, counting the option
# OUTS: None
# RETS: None
function require_option_value() {
    if [[ $2 -lt 2 ]]; then
        script_exit "No value provided for $1." 1
    fi
}

# DESC: Pick the WildFire cloud that API requests go to
# ARGS: None
# OUTS: $api_url: Read-only base URL of the API, from --region or WF_REGION
# RETS: None. Exits with an error message for an unknown region.
function select_region() {
    local name="${region:-${WF_REGION-}}"
    if [[ -z $name || $name == global ]]; then
        api_url="$global_api_url"
    elif [[ $name =~ ^[a-z]+$ && " $regions " == *" $name "* ]]; then
        api_url="https://$name.wildfire.paloaltonetworks.com/publicapi"
    else
        script_exit "Invalid region: $name. Use global or one of: $regions" 1
    fi
    readonly api_url
    verbose_print "Using the WildFire API at $api_url"
}

# DESC: Check whether a service account is set for token authentication
# ARGS: None
# OUTS: None
# RETS: 0 if WF_CLIENT_ID and WF_CLIENT_SECRET are both set, 1 if neither is.
#       Exits with an error message if only one of them is set.
function has_client_credentials() {
    if [[ -n ${WF_CLIENT_ID-} && -n ${WF_CLIENT_SECRET-} ]]; then
        return 0
    fi
    if [[ -n ${WF_CLIENT_ID-} || -n ${WF_CLIENT_SECRET-} ]]; then
        script_exit 'Set both WF_CLIENT_ID and WF_CLIENT_SECRET, or neither.' 1
    fi
    return 1
}

# DESC: Find the TSG-ID that scopes access tokens to a tenant
# ARGS: None
# OUTS: $tsg_id: WF_TSG_ID, or else the number in a service account client ID
#       of the form name@<tsg_id>.iam.panserviceaccount.com
# RETS: None. Exits with an error message if neither gives a TSG-ID.
function resolve_tsg_id() {
    local pattern='@([0-9]+)\.iam\.panserviceaccount\.com$'
    tsg_id="${WF_TSG_ID-}"
    if [[ -z $tsg_id && $WF_CLIENT_ID =~ $pattern ]]; then
        tsg_id="${BASH_REMATCH[1]}"
    fi
    if [[ -z $tsg_id ]]; then
        script_exit 'Set WF_TSG_ID. The TSG-ID could not be read from WF_CLIENT_ID.' 1
    fi
}

# DESC: Pick the credentials for API requests. The first one set wins:
#       1. -k KEY
#       2. WF_ACCESS_TOKEN
#       3. WF_CLIENT_ID and WF_CLIENT_SECRET, exchanged for an access token on
#          the first request
#       4. WF_API_KEY
# ARGS: None
# OUTS: $auth_mode: key or token
#       $api_key: The API key, in key mode
#       $token_source: env or client, in token mode
#       $access_token: The token from WF_ACCESS_TOKEN
#       $tsg_id: See resolve_tsg_id()
#       $agent: The API key type from --agent or WF_AGENT, empty if not set
# RETS: None. Exits with an error message if no credentials are set, or for
#       an unknown agent.
function select_auth() {
    agent="${agent:-${WF_AGENT-}}"
    case $agent in
        '' | pcc | prismaaccessapi) ;;
        *) script_exit "Invalid agent: $agent. Use pcc or prismaaccessapi." 1 ;;
    esac

    if [[ -n ${api_key-} ]]; then
        auth_mode=key
        verbose_print "Using the API key from -k ending in: ${api_key: -4}"
    elif [[ -n ${WF_ACCESS_TOKEN-} ]]; then
        auth_mode=token token_source=env access_token="$WF_ACCESS_TOKEN"
        verbose_print 'Using the access token from WF_ACCESS_TOKEN'
    elif has_client_credentials; then
        auth_mode=token token_source=client
        resolve_tsg_id
        verbose_print "Using service account $WF_CLIENT_ID"
    elif [[ -n ${WF_API_KEY-} ]]; then
        auth_mode=key api_key="$WF_API_KEY"
        verbose_print "Using the API key from WF_API_KEY ending in: ${api_key: -4}"
    else
        script_exit 'No credentials set. Set WF_CLIENT_ID and WF_CLIENT_SECRET for token authentication, or pass an API key with -k or WF_API_KEY.' 1
    fi

    if [[ -n $agent && $auth_mode == key ]]; then
        verbose_print "Sending the API key type: $agent"
    elif [[ -n $agent ]]; then
        verbose_print "Ignoring --agent $agent: it only applies to API keys"
    fi
}

# DESC: Escape a value for a double-quoted string in a curl config file
# ARGS: $1 (required): The value
# OUTS: The escaped value on stdout
# RETS: None
# NOTE: Escaping line breaks keeps a value from adding lines to the config.
function curl_config_escape() {
    local value="$1"
    value=${value//"\\"/"\\\\"}
    value=${value//'"'/'\"'}
    value=${value//$'\n'/'\n'}
    value=${value//$'\r'/'\r'}
    printf '%s' "$value"
}

# DESC: Print a curl -F argument that uploads a file in the form field "file"
# ARGS: $1 (required): Path of the file to upload
#       $2 (optional): File name to send instead of the one in the path
# OUTS: The argument on stdout
# RETS: None
# NOTE: curl splits a -F value at ; and , unless the file name is in double
#       quotes, and inside the quotes \ and " need a backslash.
function form_file() {
    local path="$1" name="${2-}"
    # curl reads @- from stdin, so keep a path like - or -x from looking like it
    if [[ $path == -* ]]; then
        path="./$path"
    fi
    path=${path//"\\"/"\\\\"}
    path=${path//'"'/'\"'}
    printf 'file=@"%s"' "$path"
    if [[ -n $name ]]; then
        name=${name//"\\"/"\\\\"}
        name=${name//'"'/'\"'}
        printf ';filename="%s"' "$name"
    fi
}

# DESC: Exchange the service account in WF_CLIENT_ID and WF_CLIENT_SECRET for
#       an access token
# ARGS: None
# OUTS: $access_token: The Bearer token
#       $token_expires: The value of $SECONDS at which to replace the token
# RETS: None. Exits with an error message unless the authentication service
#       returns a token.
# NOTE: curl reads the credentials from stdin, which keeps them out of the
#       process list. Call this in the current shell, not in $(...), or the
#       token is lost when the subshell exits.
function fetch_token() {
    local output http_code body started=$SECONDS expires_in=900
    local token_pattern='"access_token"[[:space:]]*:[[:space:]]*"([^"]+)"'
    local expires_pattern='"expires_in"[[:space:]]*:[[:space:]]*([0-9]+)'
    local error_pattern='"error_description"[[:space:]]*:[[:space:]]*"([^"]*)"'

    verbose_print "Requesting an access token for TSG-ID $tsg_id"
    output="$(printf 'user = "%s:%s"\n' "$(curl_config_escape "$WF_CLIENT_ID")" \
        "$(curl_config_escape "$WF_CLIENT_SECRET")" \
        | curl -sS -K - -w '\n%{http_code}' \
            --data-urlencode 'grant_type=client_credentials' \
            --data-urlencode "scope=tsg_id:$tsg_id" \
            "$auth_url")"
    http_code="${output##*$'\n'}"
    body="${output%$'\n'*}"

    if [[ $http_code != 200 ]]; then
        if [[ $body =~ $error_pattern ]]; then
            body="${BASH_REMATCH[1]}"
        fi
        script_exit "Error $http_code from the authentication service: $body" 1
    fi
    if [[ ! $body =~ $token_pattern ]]; then
        script_exit 'The authentication service returned no access token.' 1
    fi
    access_token="${BASH_REMATCH[1]}"
    if [[ $body =~ $expires_pattern ]]; then
        expires_in="${BASH_REMATCH[1]}"
    fi
    token_expires=$((started + expires_in - token_margin))
    verbose_print "Got an access token valid for $expires_in seconds"
}

# DESC: Before a request, get a new token from the service account if there
#       is none yet or the current one is about to expire
# ARGS: None
# OUTS: See fetch_token()
# RETS: None
# NOTE: A token from WF_ACCESS_TOKEN has no known expiry. It is only replaced
#       after the API rejects it, see prepare_token_retry().
function ensure_token() {
    if [[ ${token_source-} != client ]]; then
        return 0
    fi
    if [[ -z ${access_token-} ]] || ((SECONDS >= token_expires)); then
        fetch_token
    fi
}

# DESC: After the API answered 401 to an access token, set up a retry with a
#       new token from the service account
# ARGS: None
# OUTS: $token_source, $access_token: Reset so that ensure_token() fetches a
#       new token
# RETS: 0 if a retry can use a new token, 1 if there is no service account to
#       get one from
function prepare_token_retry() {
    if [[ ${auth_mode-} != token ]] || ! has_client_credentials; then
        return 1
    fi
    verbose_print 'The API rejected the access token. Retrying with a new one.'
    resolve_tsg_id
    token_source=client
    access_token=''
}

# DESC: Print the curl config lines that authenticate a request
# ARGS: None
# OUTS: The config lines on stdout. None for commands that need no
#       credentials, such as get-test-file.
# RETS: None
function auth_config() {
    case ${auth_mode-} in
        key)
            printf 'form-string = "apikey=%s"\n' "$(curl_config_escape "$api_key")"
            if [[ -n ${agent-} ]]; then
                printf 'form-string = "agent=%s"\n' "$agent"
            fi
            ;;
        token)
            printf 'header = "Authorization: Bearer %s"\n' "$(curl_config_escape "$access_token")"
            ;;
    esac
}

# DESC: Usage help
# ARGS: None
# OUTS: None
# RETS: None
function script_usage() {
    cat <<EOF

wildfire.sh - A cli client for the Palo Alto Networks WildFire API

Usage:
    ./$script_name [OPTIONS] COMMAND [COMMAND_ARGS]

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
        export WF_ACCESS_TOKEN="\$(./$script_name get-token)"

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

EOF
}

# DESC: Parse the options in front of the command
# ARGS: $@ (optional): Arguments provided to the script
# OUTS: Variables for each option, and $option_count: the number of arguments
#       consumed as options. The command and its arguments follow them.
# RETS: None
function parse_params() {
    local param total=$#
    while [[ $# -gt 0 ]]; do
        param="$1"
        case $param in
            -h | --help)
                script_usage
                exit 0
                ;;
            -V | --version)
                printf 'wildfire.sh %s\n' "$script_version"
                exit 0
                ;;
            -v | --verbose)
                verbose=true
                ;;
            -nc | --no-colour)
                no_colour=true
                ;;
            -cr | --cron)
                cron=true
                ;;
            -k | --api-key)
                require_option_value "$param" $#
                api_key="$2"
                shift
                ;;
            -r | --raw)
                raw_output=true
                ;;
            --agent)
                require_option_value "$param" $#
                agent="$2"
                shift
                ;;
            --region)
                require_option_value "$param" $#
                region="$2"
                shift
                ;;
            -*)
                script_exit "Invalid parameter was provided: $param" 1
                ;;
            *)
                break
                ;;
        esac
        shift
    done
    option_count=$((total - $#))
}

# DESC: Extract the text of the first <tag>...</tag> element in an XML string
# ARGS: $1 (required): XML string
#       $2 (required): Tag name
# OUTS: None
# RETS: None
# NOTE: A pattern match, not an XML parser. That is enough for the flat
#       responses of the WildFire API: no attributes, nesting or CDATA.
function xml_value() {
    local pattern="<$2>([^<]*)</$2>" value=''
    if [[ $1 =~ $pattern ]]; then
        value="${BASH_REMATCH[1]}"
    fi
    # Replacements stay quoted: bash 5.2+ expands an unquoted & to the match
    value=${value//"&lt;"/"<"}
    value=${value//"&gt;"/">"}
    value=${value//"&quot;"/'"'}
    value=${value//"&apos;"/"'"}
    value=${value//"&amp;"/"&"}
    printf '%s\n' "$value"
}

# DESC: Step to the next <tag>...</tag> element in $xml_rest, for responses
#       with a list of elements
# ARGS: $1 (required): Tag name
# OUTS: $xml_block: The content of the element
#       $xml_rest: The XML after the element
# RETS: 0 if there was an element, 1 if there are no more. Only call this as
#       the condition of a while or if: xml_rest="$xml"; while next_xml_block
#       tag; do ...; done
function next_xml_block() {
    if [[ $xml_rest != *"<$1>"* ]]; then
        return 1
    fi
    xml_rest="${xml_rest#*"<$1>"}"
    xml_block="${xml_rest%%"</$1>"*}"
    xml_rest="${xml_rest#*"</$1>"}"
}

# DESC: POST to a WildFire API endpoint, without judging the answer
# ARGS: $1 (required): Endpoint path below $api_url, e.g. get/verdict
#       $@ (optional): Extra curl arguments, usually form fields
# OUTS: $api_response: The response body
#       $http_code: The HTTP status, 000 if curl got no answer, for example
#                   after a network error
# RETS: None
# NOTE: Credentials come from auth_config() on stdin. If the API rejects an
#       access token, the request is retried once with a new one.
function api_request() {
    local endpoint="$1" output attempt
    shift
    for attempt in 1 2; do
        ensure_token
        # curl still prints the -w status when it fails, as 000
        output="$(auth_config | curl -sS -K - -w '\n%{http_code}' "$@" "$api_url/$endpoint")" || true
        http_code="${output##*$'\n'}"
        if [[ ! $http_code =~ ^[0-9]{3}$ ]]; then
            http_code=000
        fi
        if [[ $http_code != 401 || $attempt == 2 ]] || ! prepare_token_retry; then
            break
        fi
    done
    api_response="${output%$'\n'*}"
    api_response="${api_response%$'\n'}"
}

# DESC: POST to a WildFire API endpoint that answers with XML or JSON
# ARGS: See api_request()
# OUTS: See api_request()
# RETS: None. Exits with an error message unless the API returns HTTP 200.
function api_call() {
    api_request "$@"
    handle_http_status "$http_code"
}

# DESC: Download a file from a WildFire API endpoint
# ARGS: $1 (optional): --empty-message MESSAGE: what to print when the API
#                      sends an empty file, instead of a generic message
#       $1 (required): Endpoint path below $api_url, e.g. get/sample
#       $@ (required): curl arguments: an output option (-o PATH, or -OJ for
#                      the server's file name) and any form fields
# OUTS: None
# RETS: None. Exits with an error message unless the API returns HTTP 200.
#       Exits 4 when the API sends an empty file, which it does for web
#       artifacts of a URL it never analysed, and removes the file.
# NOTE: Credentials and retries work as in api_call(). get-test-file sets no
#       credentials, so test file requests go out without any.
function api_download() {
    local empty_message='The API sent an empty file. Nothing was saved.'
    local endpoint output http_code filename attempt
    if [[ $1 == --empty-message ]]; then
        empty_message="$2"
        shift 2
    fi
    endpoint="$1"
    shift
    for attempt in 1 2; do
        ensure_token
        output="$(auth_config | curl -sS -K - -w '%{http_code}|%{filename_effective}' "$@" "$api_url/$endpoint")"
        http_code="${output%%|*}"
        filename="${output#*|}"
        # On failure the file holds the API's error message, not the download
        if [[ $http_code != 200 && -f $filename ]]; then
            rm -f "$filename"
        fi
        if [[ $http_code != 401 || $attempt == 2 ]] || ! prepare_token_retry; then
            break
        fi
    done
    handle_http_status "$http_code"
    # Only a regular file can be empty: a device such as /dev/null or
    # /dev/stdout always reports a size of 0, and must never be removed
    if [[ -f $filename && ! -s $filename ]]; then
        rm -f "$filename"
        print_note "$empty_message"
        exit 4
    fi
    if [[ ! -e $filename ]]; then
        print_note "$empty_message"
        exit 4
    fi
    pretty_print "Download successful. File saved as: $filename"
}

# DESC: Handle HTTP status codes from API responses
# ARGS: $1 (required): HTTP status code
# OUTS: None
# RETS: None. Exits with an error message for anything but 200.
function handle_http_status() {
    local http_code="$1"
    case "$http_code" in
        200)
            return 0
            ;;
        000)
            script_exit "The request to the WildFire API failed. See the curl error above." 1
            ;;
        401)
            if [[ ${token_source-} == env ]]; then
                script_exit 'Error 401: The API rejected WF_ACCESS_TOKEN. Access tokens expire after 15 minutes. Get a new one with get-token.' 1
            elif [[ ${auth_mode-} == token ]]; then
                script_exit 'Error 401: The API rejected the access token from the service account. Check its WildFire API token in Strata Cloud Manager.' 1
            fi
            if [[ -z ${agent-} ]]; then
                script_exit "Error 401: Invalid API key. Ensure that the API key is correct. Prisma Access and Prisma Cloud Compute keys also need --agent." 1
            fi
            script_exit "Error 401: Invalid API key. Ensure that the API key is correct and belongs to the --agent product." 1
            ;;
        403)
            script_exit "Error 403: Permission Denied. Ensure your credentials have the necessary permissions." 1
            ;;
        404)
            script_exit "Error 404: Not Found. WildFire has no data for this hash or URL." 1
            ;;
        405)
            script_exit "Error 405: Unsupported Method." 1
            ;;
        413)
            script_exit "Error 413: Request Entity Too Large. Sample file size over maximum limit." 1
            ;;
        418)
            script_exit "Error 418: Unsupported File Type. Sample file type is not supported." 1
            ;;
        419)
            script_exit "Error 419: Max Request Reached. The maximum number of uploads per day has been exceeded." 1
            ;;
        420)
            script_exit "Error 420: Insufficient Arguments. Ensure the request has the required request parameters." 1
            ;;
        421)
            script_exit "Error 421: Invalid Argument. Check the hash, URL or other arguments." 1
            ;;
        422)
            script_exit "Error 422: Unprocessable Entities. The provided file or URL cannot be processed." 1
            ;;
        500)
            script_exit "Error 500: Internal Error." 1
            ;;
        513)
            script_exit "Error 513: File upload failed." 1
            ;;
        *)
            script_exit "Error $http_code: Unexpected HTTP status code." 1
            ;;
    esac
}

# DESC: Print the upload-file-info fields of a submit response, or the raw
#       XML with --raw
# ARGS: $1 (required): XML response
# OUTS: None
# RETS: None
function print_upload_info() {
    if [[ -n ${raw_output-} ]]; then
        printf '%s\n' "$1"
        return 0
    fi
    pretty_print 'Upload File Info' "$ta_bold"
    printf 'URL:       %s\n' "$(xml_value "$1" url)"
    printf 'File Type: %s\n' "$(xml_value "$1" filetype)"
    printf 'File Name: %s\n' "$(xml_value "$1" filename)"
    printf 'SHA256:    %s\n' "$(xml_value "$1" sha256)"
    printf 'MD5:       %s\n' "$(xml_value "$1" md5)"
    printf 'Size:      %s bytes\n' "$(xml_value "$1" size)"
}

# DESC: Print the submit-link-info elements of a submit-link or submit-links
#       response, or the raw XML with --raw
# ARGS: $1 (required): XML response
# OUTS: None
# RETS: None
function print_link_info() {
    local separator=''
    if [[ -n ${raw_output-} ]]; then
        printf '%s\n' "$1"
        return 0
    fi
    pretty_print 'Submit Link Info' "$ta_bold"
    xml_rest="$1"
    while next_xml_block submit-link-info; do
        printf '%s' "$separator"
        separator=$'\n'
        printf 'URL:    %s\n' "$(xml_value "$xml_block" url)"
        printf 'SHA256: %s\n' "$(xml_value "$xml_block" sha256)"
        printf 'MD5:    %s\n' "$(xml_value "$xml_block" md5)"
    done
}

# DESC: Describe a verdict code from the API
# ARGS: $1 (required): The verdict code
# OUTS: $verdict_label: Name of the verdict
#       $verdict_colour: Colour to print it in
#       $verdict_status: Exit status for it, see script_usage()
# RETS: None
function classify_verdict() {
    case $1 in
        0) verdict_label='Benign' verdict_colour="$fg_green" verdict_status=0 ;;
        1) verdict_label='Malware' verdict_colour="$fg_red" verdict_status=3 ;;
        2) verdict_label='Grayware' verdict_colour="$fg_red" verdict_status=3 ;;
        4) verdict_label='Phishing' verdict_colour="$fg_magenta" verdict_status=3 ;;
        5) verdict_label='C2' verdict_colour="$fg_red" verdict_status=3 ;;
        -100) verdict_label='Pending' verdict_colour="$fg_blue" verdict_status=4 ;;
        -101) verdict_label='Error' verdict_colour="$fg_yellow" verdict_status=4 ;;
        -102) verdict_label='Unknown' verdict_colour="$fg_yellow" verdict_status=4 ;;
        -103) verdict_label='Invalid hash' verdict_colour="$fg_yellow" verdict_status=1 ;;
        *) verdict_label='Unrecognised' verdict_colour="$fg_yellow" verdict_status=4 ;;
    esac
}

# DESC: Get the verdict for a file hash or a web page
# ARGS: $1 (required): The form field: hash or url
#       $2 (required): The hash or URL
# OUTS: $api_response: The XML response
#       $verdict_code: The verdict code, see classify_verdict()
# RETS: None
function fetch_verdict() {
    api_call get/verdict --form-string "$1=$2"
    verdict_code="$(xml_value "$api_response" verdict)"
}

# DESC: Print the verdict in a get-verdict response, or the raw XML with --raw
# ARGS: $1 (required): XML response with one get-verdict-info element
# OUTS: See classify_verdict()
# RETS: None
function print_verdict() {
    local code field value
    code="$(xml_value "$1" verdict)"
    classify_verdict "$code"
    if [[ -n ${raw_output-} ]]; then
        printf '%s\n' "$1"
        return 0
    fi
    pretty_print 'Verdict' "$ta_bold"
    for field in url:URL md5:MD5 sha256:SHA256 analysis_time:Analysed valid:Valid; do
        value="$(xml_value "$1" "${field%%:*}")"
        if [[ -n $value ]]; then
            printf '%-10s%s\n' "${field#*:}:" "$value"
        fi
    done
    printf '%-10s' 'Verdict:'
    pretty_print "$verdict_label" "$verdict_colour" true
    printf ' (%s)\n' "$code"
}

# DESC: Exit with an error unless the API accepts a sample password
# ARGS: $1 (required): The password, empty for none
# OUTS: None
# RETS: None
function check_password() {
    if [[ ${#1} -gt 256 ]]; then
        script_exit 'The password is longer than 256 characters.' 1
    fi
}

# DESC: Upload a file to /submit/file
# ARGS: $1 (required): Path of the file
#       $2 (optional): Password that decrypts the file
# OUTS: $api_response: The XML response
# RETS: None
# NOTE: The password goes on curl's command line. It protects a sample, not
#       an account, and is already on this script's command line.
function upload_file() {
    local args=(-F "$(form_file "$1")")
    if [[ -n ${2-} ]]; then
        args+=(--form-string "password=$2")
    fi
    api_call submit/file "${args[@]}"
}

# DESC: Compute the SHA256 of a file
# ARGS: $1 (required): Path of the file
# OUTS: $file_sha256: The lowercase hex digest
# RETS: None. Exits with an error message if no hash tool is installed.
# NOTE: Call this in the current shell, not in $(...), so that its errors end
#       the script.
function hash_file() {
    local path="$1" output pattern='^[0-9a-f]{64}$'
    if [[ $path == -* ]]; then
        path="./$path"
    fi
    if command -v sha256sum >/dev/null 2>&1; then
        output="$(sha256sum "$path")"
    elif command -v shasum >/dev/null 2>&1; then
        output="$(shasum -a 256 "$path")"
    elif command -v openssl >/dev/null 2>&1; then
        # OpenSSL prints SHA2-256(path)= hex, LibreSSL SHA256(path)= hex
        output="$(openssl dgst -sha256 "$path")"
        output="${output##* }"
    else
        script_exit 'Hashing a file needs sha256sum, shasum or openssl.' 1
    fi
    # sha256sum and shasum print "hex  path", with a \ in front for a path
    # that holds a backslash or a line break
    output="${output%% *}"
    output="${output#\\}"
    if [[ ! $output =~ $pattern ]]; then
        script_exit "Could not compute the SHA256 of $1." 1
    fi
    file_sha256="$output"
}

# DESC: Write a clean copy of a list file: one entry per line, without blank
#       lines or the white space around entries, and with \n line breaks
#       whatever the original used (\r\n, \r or \n)
# ARGS: $1 (required): Path of the list file
#       $2 (optional): A first line to add, such as panlnk. Lines in the file
#                      that equal it are left out.
# OUTS: $list_path: The copy, which script_trap_exit() removes
#       $temp_file: The same path
#       $line_count: The number of entries in the copy
# RETS: None
function write_list_file() {
    local line header="${2-}"
    temp_file="$(mktemp "${TMPDIR:-/tmp}/$script_name.XXXXXX")"
    list_path="$temp_file"
    line_count=0
    {
        if [[ -n $header ]]; then
            printf '%s\n' "$header"
        fi
        while IFS= read -r line || [[ -n $line ]]; do
            line="${line#"${line%%[![:space:]]*}"}"
            line="${line%"${line##*[![:space:]]}"}"
            if [[ -n $line && $line != "$header" ]]; then
                printf '%s\n' "$line"
                line_count=$((line_count + 1))
            fi
        done < <(tr '\r' '\n' <"$1")
    } >"$temp_file"
}

# DESC: Submit a file unless WildFire knows it. The docs advise checking the
#       verdict first, and submitting only a file WildFire has never seen.
# ARGS: $1 (required): Path of the file
#       $2 (optional): Password that decrypts the file
# OUTS: $file_sha256: See hash_file()
#       $api_response, $verdict_code: The verdict, see fetch_verdict()
#       $upload_response: The upload-file-info XML, empty if the file was not
#                         submitted
# RETS: None
function submit_unless_known() {
    local verdict_xml
    upload_response=''
    hash_file "$1"
    verbose_print "Checking the verdict for $1 (SHA256 $file_sha256)"
    fetch_verdict hash "$file_sha256"
    if [[ $verdict_code != -102 ]]; then
        verbose_print 'WildFire knows this file. Not submitting it.'
        return 0
    fi
    verdict_xml="$api_response"
    verbose_print "Submitting file $1 to WildFire API"
    upload_file "$1" "${2-}"
    upload_response="$api_response"
    api_response="$verdict_xml"
}

# DESC: Submit a file unless WildFire knows it, then poll its verdict until it
#       is no longer pending or the time runs out
# ARGS: $1 (required): Path of the file
#       $2 (required): Seconds to wait at most, in base 10
#       $3 (optional): Password that decrypts the file
# OUTS: $api_response, $verdict_code: The last verdict, see fetch_verdict()
#       $wait_timed_out: true if the verdict was still pending at the end
# RETS: None
# NOTE: A failed check, from a network error or a 5xx answer, is tried again
#       at the next check. Three failed checks in a row end the wait. Only a
#       service account renews its access token: a token from WF_ACCESS_TOKEN
#       alone expires after 15 minutes.
function submit_and_wait() {
    local deadline=$((SECONDS + $2)) since=$SECONDS delay remaining verdict_xml
    local failures=0
    wait_timed_out=''
    submit_unless_known "$1" "${3-}"
    if [[ -n $upload_response ]]; then
        if [[ -n ${verbose-} ]]; then
            print_upload_info "$upload_response" >&2
        fi
        printf 'Submitted %s. WildFire takes a few minutes to analyse it.\n' "$1" >&2
        since=$SECONDS
        delay=$wait_first
    elif [[ $verdict_code == -100 ]]; then
        verbose_print 'WildFire is still analysing this file.'
        delay=$wait_fast
    else
        return 0
    fi

    # Right after a submission the verdict can still be -102
    verdict_xml="$api_response"
    while [[ $verdict_code == -100 || $verdict_code == -102 ]]; do
        remaining=$((deadline - SECONDS))
        if [[ $remaining -le 0 ]]; then
            wait_timed_out=true
            break
        fi
        if [[ $delay -gt $remaining ]]; then
            delay=$remaining
        fi
        verbose_print "Checking the verdict again in $delay seconds"
        sleep "$delay"
        api_request get/verdict --form-string "hash=$file_sha256"
        if [[ $http_code == 000 || $http_code == 5?? ]] && [[ $failures -lt 2 ]]; then
            failures=$((failures + 1))
            printf 'Checking the verdict failed (HTTP %s). Trying again at the next check.\n' "$http_code" >&2
        else
            handle_http_status "$http_code"
            failures=0
            verdict_xml="$api_response"
            verdict_code="$(xml_value "$verdict_xml" verdict)"
        fi
        if [[ $((SECONDS - since)) -lt $wait_fast_until ]]; then
            delay=$wait_fast
        else
            delay=$wait_slow
        fi
    done
    api_response="$verdict_xml"
}

# DESC: Print the verdict for a file hash or a web page, or submit a file and
#       wait for its verdict
# ARGS: $@ (required): HASH, --url URL, or --submit-and-wait [--timeout
#                      SECONDS] [--password PASSWORD] FILE
# OUTS: None
# RETS: Does not return. Exits with the verdict status from script_usage().
function get_verdict() {
    local url='' wait='' timeout='' password='' has_url='' has_timeout='' has_password=''
    while [[ $# -gt 0 ]]; do
        case $1 in
            --url)
                require_option_value "$1" $#
                url="$2" has_url=true
                shift
                ;;
            --submit-and-wait)
                wait=true
                ;;
            --timeout)
                require_option_value "$1" $#
                timeout="$2" has_timeout=true
                shift
                ;;
            --password)
                require_option_value "$1" $#
                password="$2" has_password=true
                shift
                ;;
            --)
                shift
                break
                ;;
            -*)
                script_exit "Invalid option for get-verdict: $1" 1
                ;;
            *)
                break
                ;;
        esac
        shift
    done
    check_arguments get-verdict 1 "$@"

    if [[ -n $has_url && -n $wait ]]; then
        script_exit 'Use either --url or --submit-and-wait, not both.' 1
    fi
    if [[ -n $has_url && $# -gt 0 ]]; then
        script_exit 'Pass either a hash or --url URL, not both.' 1
    fi
    if [[ -z $wait && -n $has_timeout$has_password ]]; then
        script_exit '--timeout and --password only work with --submit-and-wait.' 1
    fi

    wait_timed_out=''
    if [[ -n $wait ]]; then
        if [[ $# -lt 1 ]]; then
            script_exit 'No file provided for get-verdict --submit-and-wait.' 1
        fi
        if [[ -n $timeout && ! $timeout =~ ^[0-9]+$ ]]; then
            script_exit "Invalid timeout: $timeout. Use a number of seconds." 1
        fi
        # Read 08 as 8: bash takes a number with a leading 0 for octal
        timeout=$((10#${timeout:-$wait_timeout}))
        check_password "$password"
        if [[ ! -f $1 ]]; then
            script_exit "File not found: $1" 1
        fi
        submit_and_wait "$1" "$timeout" "$password"
    elif [[ -n $has_url ]]; then
        verbose_print "Performing get-verdict for $url"
        fetch_verdict url "$url"
    else
        if [[ $# -lt 1 ]]; then
            script_exit 'No hash provided for get-verdict command.' 1
        fi
        verbose_print "Performing get-verdict for $1"
        fetch_verdict hash "$1"
    fi

    print_verdict "$api_response"
    if [[ -n $wait_timed_out ]]; then
        print_note "No verdict after $timeout seconds."
    fi
    # For a URL it has not analysed, WildFire sends the verdict of a parent
    # URL, marked as no longer valid. That is no reason to call the URL benign.
    if [[ $verdict_status == 0 && $(xml_value "$api_response" valid) == [Nn]o ]]; then
        print_note 'WildFire marks this verdict as no longer valid: it is outdated, or it belongs to a parent URL.'
        exit 4
    fi
    exit "$verdict_status"
}

# DESC: Print the verdicts for the hashes in a file
# ARGS: $1 (required): Path of a file with up to 500 hashes, one per line
# OUTS: None
# RETS: Does not return. Exits 3 if any hash is malicious, else 1 if any is
#       invalid, else 4 if any has no verdict yet, else 0.
function get_verdicts() {
    local status=0 count=0 code sha256 md5
    check_arguments get-verdicts 1 "$@"
    if [[ $# -lt 1 ]]; then
        script_exit 'No file provided for get-verdicts command.' 1
    fi
    if [[ ! -f $1 ]]; then
        script_exit "File not found: $1" 1
    fi
    write_list_file "$1"
    if [[ $line_count -lt 1 ]]; then
        script_exit "No hashes in $1." 1
    fi
    if [[ $line_count -gt 500 ]]; then
        script_exit "get-verdicts takes at most 500 hashes. $1 has $line_count." 1
    fi

    verbose_print "Performing get-verdicts for the $line_count hashes in $1"
    api_call get/verdicts -F "$(form_file "$list_path" "${1##*/}")"

    if [[ -z ${raw_output-} ]]; then
        pretty_print 'Verdicts' "$ta_bold"
    fi
    xml_rest="$api_response"
    while next_xml_block get-verdict-info; do
        count=$((count + 1))
        code="$(xml_value "$xml_block" verdict)"
        classify_verdict "$code"
        case "$status:$verdict_status" in
            3:* | *:3) status=3 ;;
            1:* | *:1) status=1 ;;
            4:* | *:4) status=4 ;;
            *) status=0 ;;
        esac
        if [[ -z ${raw_output-} ]]; then
            sha256="$(xml_value "$xml_block" sha256)"
            md5="$(xml_value "$xml_block" md5)"
            printf '%-64s  ' "${sha256:-$md5}"
            pretty_print "$verdict_label" "$verdict_colour" true
            printf ' (%s)\n' "$code"
        fi
    done
    if [[ -n ${raw_output-} ]]; then
        printf '%s\n' "$api_response"
    fi
    if [[ $count -eq 0 ]]; then
        script_exit 'The API returned no verdicts.' 1
    fi
    exit "$status"
}

# DESC: Submit a file to the WildFire API
# ARGS: $@ (required): [--password PASSWORD] [--unless-verdict] FILE
# OUTS: None
# RETS: None. With --unless-verdict, does not return: exits with the verdict
#       status from script_usage(), or 4 after submitting the file.
function submit_file() {
    local password='' unless=''
    while [[ $# -gt 0 ]]; do
        case $1 in
            --password)
                require_option_value "$1" $#
                password="$2"
                shift
                ;;
            --unless-verdict)
                unless=true
                ;;
            --)
                shift
                break
                ;;
            -*)
                script_exit "Invalid option for submit-file: $1" 1
                ;;
            *)
                break
                ;;
        esac
        shift
    done
    check_arguments submit-file 1 "$@"

    check_password "$password"
    if [[ $# -lt 1 ]]; then
        script_exit 'No file path provided for submit-file command.' 1
    fi
    if [[ ! -f $1 ]]; then
        script_exit "File not found: $1" 1
    fi

    if [[ -n $unless ]]; then
        submit_unless_known "$1" "$password"
        if [[ -z $upload_response ]]; then
            print_verdict "$api_response"
            exit "$verdict_status"
        fi
        print_upload_info "$upload_response"
        exit 4
    fi

    verbose_print "Submitting file $1 to WildFire API"
    upload_file "$1" "$password"
    print_upload_info "$api_response"
}

# DESC: Submit a URL to the WildFire API
# ARGS: $1 (required): The URL to submit
# OUTS: None
# RETS: None
function submit_url() {
    check_arguments submit-url 1 "$@"
    if [[ $# -lt 1 ]]; then
        script_exit 'No URL provided for submit-url command.' 1
    fi

    local url="$1" filename context
    local args=(--form-string "url=$url")
    verbose_print "Submitting URL $url to WildFire API"

    # Pass the file name along when the URL ends in a known file extension
    filename="${url##*/}"
    if [[ $filename =~ \.(pdf|js|vbs|ps1|sh|pl|bat|csv|slk|iqy|cmd|hta|py|pyc|html|xml|asp|aspx|exe)$ ]]; then
        context="$(printf '{"filename":"%s"}' "$filename" | base64 | tr -d '\n')"
        args+=(--form-string "context=$context")
    fi

    api_call submit/url "${args[@]}"
    print_upload_info "$api_response"
}

# DESC: Submit a web page to the WildFire API
# ARGS: $1 (required): The URL of the web page
# OUTS: None
# RETS: None
function submit_link() {
    check_arguments submit-link 1 "$@"
    if [[ $# -lt 1 ]]; then
        script_exit 'No URL provided for submit-link command.' 1
    fi

    verbose_print "Submitting link $1 to WildFire API"
    api_call submit/link --form-string "link=$1"
    print_link_info "$api_response"
}

# DESC: Submit the web pages listed in a file to the WildFire API
# ARGS: $1 (required): Path of a file with up to 1000 URLs, one per line
# OUTS: None
# RETS: None
# NOTE: The API needs panlnk as the first line, so the upload is a copy of the
#       file with that line, see write_list_file().
function submit_links() {
    check_arguments submit-links 1 "$@"
    if [[ $# -lt 1 ]]; then
        script_exit 'No file provided for submit-links command.' 1
    fi
    if [[ ! -f $1 ]]; then
        script_exit "File not found: $1" 1
    fi
    write_list_file "$1" panlnk
    if [[ $line_count -lt 1 ]]; then
        script_exit "No links in $1." 1
    fi
    if [[ $line_count -gt 1000 ]]; then
        script_exit "submit-links takes at most 1000 links. $1 has $line_count." 1
    fi

    verbose_print "Submitting the $line_count links in $1 to WildFire API"
    api_call submit/links -F "$(form_file "$list_path" "${1##*/}")"
    print_link_info "$api_response"
}

# DESC: Get the sample file for a given hash
# ARGS: $1 (required): The file hash to get the sample for
# OUTS: None
# RETS: None
function get_sample() {
    check_arguments get-sample 1 "$@"
    if [[ $# -lt 1 ]]; then
        script_exit 'No hash provided for get-sample command.' 1
    fi

    verbose_print "Fetching sample for hash $1 from WildFire API"
    api_download get/sample -OJ --form-string "hash=$1"
}

# DESC: Get the packet capture that WildFire recorded while analysing a sample
# ARGS: $1 (required): The file hash of the sample
#       $2 (optional): The analysis platform number, such as 61
# OUTS: None
# RETS: None
function get_pcap() {
    check_arguments get-pcap 2 "$@"
    if [[ $# -lt 1 ]]; then
        script_exit 'No hash provided for get-pcap command.' 1
    fi

    local args=(-OJ --form-string "hash=$1")
    if [[ -n ${2-} ]]; then
        if [[ ! $2 =~ ^[0-9]+$ ]]; then
            script_exit "Invalid platform: $2. Use a platform number, such as 61." 1
        fi
        args+=(--form-string "platform=$2")
    fi

    verbose_print "Fetching the packet capture for hash $1 from WildFire API"
    api_download get/pcap "${args[@]}"
}

# DESC: Get a test file of the specified type from the WildFire API
# ARGS: $1 (required): The file type to get the test file for (pe, macos, apk, elf)
#       $2 (optional): The output path to save the test file
# OUTS: None
# RETS: None
function get_test_file() {
    check_arguments get-test-file 2 "$@"
    if [[ $# -lt 1 ]]; then
        script_exit 'No file type provided for get-test-file command.' 1
    fi
    case $1 in
        pe | macos | apk | elf) ;;
        *) script_exit "Invalid file type provided: $1" 1 ;;
    esac

    verbose_print "Fetching test file for type $1 from WildFire API"
    if [[ -n ${2-} ]]; then
        api_download "test/$1" -o "$2"
    else
        api_download "test/$1" -OJ
    fi
}

# DESC: Print the JSON report for a web page
# ARGS: $1 (required): The URL of the web page
# OUTS: The JSON on stdout
# RETS: Does not return. Exits 0 with a report for the URL, 4 when WildFire has
#       no report for it, 1 on errors.
# NOTE: The checks follow the answers the API gives: an empty "report" string
#       when there is no report, and "url_type": "best match" when the report
#       is for another URL. The report itself is a JSON string inside the
#       response, so its own quotes are escaped and cannot match these.
function get_url_report() {
    local success='"success"[[:space:]]*:[[:space:]]*true'
    local empty_report='"report"[[:space:]]*:[[:space:]]*""'
    local best_match='"url_type"[[:space:]]*:[[:space:]]*"best match"'

    verbose_print "Fetching the report for $1 from WildFire API"
    api_call get/report --form-string "url=$1"
    printf '%s\n' "$api_response"

    if [[ ! $api_response =~ $success ]]; then
        script_exit 'The API did not return a report.' 1
    fi
    if [[ $api_response =~ $empty_report ]]; then
        print_note 'No report yet. WildFire has not analysed this URL, or is still analysing it.'
        exit 4
    fi
    if [[ $api_response =~ $best_match ]]; then
        print_note 'WildFire has no report for this exact URL. This report is for the best match.'
        exit 4
    fi
    exit 0
}

# DESC: Get the report for a file hash, or for a web page with --url
# ARGS: $@ (required): HASH [FORMAT], or --url URL. FORMAT is xml, pdf
#                      (default) or maec.
# OUTS: None
# RETS: None
function get_report() {
    local url='' has_url=''
    while [[ $# -gt 0 ]]; do
        case $1 in
            --url)
                require_option_value "$1" $#
                url="$2" has_url=true
                shift
                ;;
            --)
                shift
                break
                ;;
            -*)
                script_exit "Invalid option for get-report: $1" 1
                ;;
            *)
                break
                ;;
        esac
        shift
    done
    check_arguments get-report 2 "$@"

    if [[ -n $has_url ]]; then
        if [[ $# -gt 0 ]]; then
            script_exit 'Pass either a hash or --url URL, not both.' 1
        fi
        get_url_report "$url"
    fi
    if [[ $# -lt 1 ]]; then
        script_exit 'No hash provided for get-report command.' 1
    fi

    local format="${2:-pdf}"
    verbose_print "Fetching report for hash $1 in format $format from WildFire API"
    api_download get/report -o "$1.$format" --form-string "hash=$1" \
        --form-string "format=$format"
}

# DESC: Download the screenshots and files of a web page analysis as a .tgz
# ARGS: $1 (required): The URL of the web page
#       $2 (optional): Comma-separated types: screenshot, download_files
# OUTS: None
# RETS: None. Exits 4 for a URL that WildFire never analysed, see
#       api_download().
function get_webartifacts() {
    check_arguments get-webartifacts 2 "$@"
    if [[ $# -lt 1 ]]; then
        script_exit 'No URL provided for get-webartifacts command.' 1
    fi

    local args=(-OJ --form-string "url=$1")
    local pattern='^(screenshot|download_files)(,(screenshot|download_files))*$'
    if [[ -n ${2-} ]]; then
        if [[ ! $2 =~ $pattern ]]; then
            script_exit "Invalid types: $2. Use screenshot, download_files or both, separated by a comma." 1
        fi
        args+=(--form-string "types=$2")
    fi

    verbose_print "Fetching the web artifacts for $1 from WildFire API"
    api_download --empty-message "WildFire has no web artifacts for $1. It may never have analysed it." \
        get/webartifacts "${args[@]}"
}

# DESC: Print an access token from the service account, for WF_ACCESS_TOKEN
# ARGS: None
# OUTS: The token on stdout
# RETS: None
function get_token() {
    check_arguments get-token 0 "$@"
    if ! has_client_credentials; then
        script_exit 'get-token needs WF_CLIENT_ID and WF_CLIENT_SECRET.' 1
    fi
    resolve_tsg_id
    fetch_token
    printf '%s\n' "$access_token"
}

# DESC: Main control flow
# ARGS: $@ (optional): Arguments provided to the script
# OUTS: None
# RETS: None
function main() {
    trap script_trap_err ERR
    trap script_trap_exit EXIT

    script_init "$@"
    parse_params "$@"
    shift "$option_count"
    cron_init
    colour_init
    verbose_print "Verbose mode enabled"

    if [[ $# -eq 0 ]]; then
        script_usage >&2
        exit 1
    fi
    local command="$1"
    shift

    if [[ $command == *[[:space:]]* || " $commands " != *" $command "* ]]; then
        script_exit "Invalid command was provided: $command" 1
    fi
    # get-token only talks to the authentication service, and test files
    # need no credentials
    case $command in
        get-token) ;;
        get-test-file)
            select_region
            ;;
        *)
            select_region
            select_auth
            ;;
    esac
    check_binary curl

    # Each command has a function of the same name: get-verdict -> get_verdict
    "${command//-/_}" "$@"
}

# Invoke main with args if not sourced
# Approach via: https://stackoverflow.com/a/28776166/8787985
if ! (return 0 2>/dev/null); then
    main "$@"
fi
