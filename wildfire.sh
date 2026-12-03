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

readonly api_url='https://wildfire.paloaltonetworks.com/publicapi'
readonly auth_url='https://auth.apps.paloaltonetworks.com/am/oauth2/access_token'

# Seconds before it expires that an access token from the service account gets
# replaced. Covers clock differences with the server and slow requests.
readonly token_margin=60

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
#       get_verdict() also exits 3 or 4, see script_usage().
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
# RETS: None. Exits with an error message if no credentials are set.
function select_auth() {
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
}

# DESC: Escape a value for a double-quoted string in a curl config file
# ARGS: $1 (required): The value
# OUTS: The escaped value on stdout
# RETS: None
function curl_config_escape() {
    local value="$1"
    value=${value//"\\"/"\\\\"}
    value=${value//'"'/'\"'}
    printf '%s' "$value"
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
        export WF_ACCESS_TOKEN="\$(./$script_name get-token)"

Exit status of get-verdict:
    0  Benign
    1  Error (invalid hash, API or network failure)
    3  Malware, grayware, phishing or C2
    4  No verdict yet (pending, unknown, analysis error)

Dependencies:
    - bash 3.2+
    - curl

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
                if [[ $# -lt 2 ]]; then
                    script_exit "No value provided for $param." 1
                fi
                api_key="$2"
                shift
                ;;
            -r | --raw)
                raw_output=true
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

# DESC: POST to a WildFire API endpoint that answers with XML
# ARGS: $1 (required): Endpoint path below $api_url, e.g. get/verdict
#       $@ (optional): Extra curl arguments, usually form fields
# OUTS: $api_response: The response body
# RETS: None. Exits with an error message unless the API returns HTTP 200.
# NOTE: Credentials come from auth_config() on stdin. If the API rejects an
#       access token, the request is retried once with a new one.
function api_call() {
    local endpoint="$1" output http_code attempt
    shift
    for attempt in 1 2; do
        ensure_token
        output="$(auth_config | curl -sS -K - -w '\n%{http_code}' "$@" "$api_url/$endpoint")"
        http_code="${output##*$'\n'}"
        if [[ $http_code != 401 || $attempt == 2 ]] || ! prepare_token_retry; then
            break
        fi
    done
    api_response="${output%$'\n'*}"
    api_response="${api_response%$'\n'}"
    handle_http_status "$http_code"
}

# DESC: Download a file from a WildFire API endpoint
# ARGS: $1 (required): Endpoint path below $api_url, e.g. get/sample
#       $@ (required): curl arguments: an output option (-o PATH, or -OJ for
#                      the server's file name) and any form fields
# OUTS: None
# RETS: None. Exits with an error message unless the API returns HTTP 200.
# NOTE: Credentials and retries work as in api_call(). get-test-file sets no
#       credentials, so test file requests go out without any.
function api_download() {
    local endpoint="$1" output http_code filename attempt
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
        401)
            if [[ ${token_source-} == env ]]; then
                script_exit 'Error 401: The API rejected WF_ACCESS_TOKEN. Access tokens expire after 15 minutes. Get a new one with get-token.' 1
            elif [[ ${auth_mode-} == token ]]; then
                script_exit 'Error 401: The API rejected the access token from the service account. Check its WildFire API token in Strata Cloud Manager.' 1
            fi
            script_exit "Error 401: Invalid API key. Ensure that the API key is correct." 1
            ;;
        403)
            script_exit "Error 403: Permission Denied. Ensure your credentials have the necessary permissions." 1
            ;;
        404)
            script_exit "Error 404: Not Found. The sample or report was not found." 1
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
            script_exit "Error 421: Invalid Argument. Likely invalid hash." 1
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

# DESC: Print the verdict for a file hash
# ARGS: $1 (required): md5 or sha256 hash
# OUTS: None
# RETS: Does not return. Exits with the verdict status from script_usage().
function get_verdict() {
    if [[ $# -lt 1 ]]; then
        script_exit 'No hash provided for get-verdict command.' 1
    fi

    verbose_print "Performing get-verdict for $1"
    api_call get/verdict --form-string "hash=$1"

    local code label colour status
    code="$(xml_value "$api_response" verdict)"
    case $code in
        0) label='Benign' colour="$fg_green" status=0 ;;
        1) label='Malware' colour="$fg_red" status=3 ;;
        2) label='Grayware' colour="$fg_red" status=3 ;;
        4) label='Phishing' colour="$fg_magenta" status=3 ;;
        5) label='C2' colour="$fg_red" status=3 ;;
        -100) label='Pending' colour="$fg_blue" status=4 ;;
        -101) label='Error' colour="$fg_yellow" status=4 ;;
        -102) label='Unknown' colour="$fg_yellow" status=4 ;;
        -103) label='Invalid hash' colour="$fg_yellow" status=1 ;;
        *) label='Unrecognised' colour="$fg_yellow" status=4 ;;
    esac

    if [[ -n ${raw_output-} ]]; then
        printf '%s\n' "$api_response"
    else
        pretty_print 'Verdict' "$ta_bold"
        printf 'MD5:     %s\n' "$(xml_value "$api_response" md5)"
        printf 'SHA256:  %s\n' "$(xml_value "$api_response" sha256)"
        printf 'Verdict: '
        pretty_print "$label" "$colour" true
        printf ' (%s)\n' "$code"
    fi
    exit "$status"
}

# DESC: Submit a file to the WildFire API
# ARGS: $1 (required): The file path to submit
# OUTS: None
# RETS: None
function submit_file() {
    if [[ $# -lt 1 ]]; then
        script_exit 'No file path provided for submit-file command.' 1
    fi
    if [[ ! -f $1 ]]; then
        script_exit "File not found: $1" 1
    fi

    verbose_print "Submitting file $1 to WildFire API"
    api_call submit/file -F "file=@$1"
    print_upload_info "$api_response"
}

# DESC: Submit a URL to the WildFire API
# ARGS: $1 (required): The URL to submit
# OUTS: None
# RETS: None
function submit_url() {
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

# DESC: Get the sample file for a given hash
# ARGS: $1 (required): The file hash to get the sample for
# OUTS: None
# RETS: None
function get_sample() {
    if [[ $# -lt 1 ]]; then
        script_exit 'No hash provided for get-sample command.' 1
    fi

    verbose_print "Fetching sample for hash $1 from WildFire API"
    api_download get/sample -OJ --form-string "hash=$1"
}

# DESC: Get a test file of the specified type from the WildFire API
# ARGS: $1 (required): The file type to get the test file for (pe, macos, apk, elf)
#       $2 (optional): The output path to save the test file
# OUTS: None
# RETS: None
function get_test_file() {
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

# DESC: Get the report for a file hash
# ARGS: $1 (required): The file hash to get the report for
#       $2 (optional): The format of the report: xml, pdf (default) or maec
# OUTS: None
# RETS: None
function get_report() {
    if [[ $# -lt 1 ]]; then
        script_exit 'No hash provided for get-report command.' 1
    fi

    local format="${2:-pdf}"
    verbose_print "Fetching report for hash $1 in format $format from WildFire API"
    api_download get/report -o "$1.$format" --form-string "hash=$1" \
        --form-string "format=$format"
}

# DESC: Print an access token from the service account, for WF_ACCESS_TOKEN
# ARGS: None
# OUTS: The token on stdout
# RETS: None
function get_token() {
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

    case $command in
        get-test-file | get-token) ;;
        get-verdict | submit-file | submit-url | get-sample | get-report)
            select_auth
            ;;
        *)
            script_exit "Invalid command was provided: $command" 1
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
