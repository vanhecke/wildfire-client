#!/usr/bin/env bash

# A cli client for the Palo Alto Networks WildFire API

# Enable xtrace if the DEBUG environment variable is set
if [[ ${DEBUG-} =~ ^1|yes|true$ ]]; then
    set -o xtrace       # Trace the execution of the script (debug)
fi

# Only enable these shell behaviours if we're not being sourced
# Approach via: https://stackoverflow.com/a/28776166/8787985
if ! (return 0 2> /dev/null); then
    # A better class of script...
    set -o errexit      # Exit on most errors (see the manual)
    set -o nounset      # Disallow expansion of unset variables
    set -o pipefail     # Use last non-zero exit code in a pipeline
fi

# Enable errtrace or the error trap handler will not work as expected
set -o errtrace         # Ensure the error trap handler is inherited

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
        printf '%b\n' "$ta_none"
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
    cd "$orig_cwd"

    # Remove Cron mode script log
    if [[ -n ${cron-} && -f ${script_output-} ]]; then
        rm "$script_output"
    fi

    # Remove script execution lock
    if [[ -d ${script_lock-} ]]; then
        rmdir "$script_lock"
    fi

    # Restore terminal colours
    printf '%b' "$ta_none"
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
function script_exit() {
    if [[ $# -eq 1 ]]; then
        printf '%s\n' "$1"
        exit 0
    fi

    if [[ ${2-} =~ ^[0-9]+$ ]]; then
        printf '%b\n' "$1"
        # If we've been provided a non-zero exit code run the error trap
        if [[ $2 -ne 0 ]]; then
            script_trap_err "$2"
        else
            exit 0
        fi
    fi

    script_exit 'Missing required argument to script_exit()!' 2
}

# DESC: Generic script initialisation
# ARGS: $@ (optional): Arguments provided to the script
# OUTS: $orig_cwd: The current working directory when the script was run
#       $script_path: The full path to the script
#       $script_dir: The directory path of the script
#       $script_name: The file name of the script
#       $script_params: The original parameters provided to the script
#       $ta_none: The ANSI control code to reset all text attributes
# RETS: None
# NOTE: $script_path only contains the path that was used to call the script
#       and will not resolve any symlinks which may be present in the path.
#       You can use a tool like realpath to obtain the "true" path. The same
#       caveat applies to both the $script_dir and $script_name variables.
# shellcheck disable=SC2034
function script_init() {
    # Useful variables
    readonly orig_cwd="$PWD"
    readonly script_params="$*"
    readonly script_path="${BASH_SOURCE[0]}"
    script_dir="$(dirname "$script_path")"
    script_name="$(basename "$script_path")"
    readonly script_dir script_name

    # Important to always set as we use it in the exit handler
    # shellcheck disable=SC2155
    readonly ta_none="$(tput sgr0 2> /dev/null || true)"
}

# DESC: Initialise colour variables
# ARGS: None
# OUTS: Read-only variables with ANSI control codes
# RETS: None
# NOTE: If --no-colour was set the variables will be empty. The output of the
#       $ta_none variable after each tput is redundant during normal execution,
#       but ensures the terminal output isn't mangled when running with xtrace.
# shellcheck disable=SC2034,SC2155
function colour_init() {
    if [[ -z ${no_colour-} ]]; then
        # Text attributes
        readonly ta_bold="$(tput bold 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly ta_uscore="$(tput smul 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly ta_blink="$(tput blink 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly ta_reverse="$(tput rev 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly ta_conceal="$(tput invis 2> /dev/null || true)"
        printf '%b' "$ta_none"

        # Foreground codes
        readonly fg_black="$(tput setaf 0 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly fg_blue="$(tput setaf 4 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly fg_cyan="$(tput setaf 6 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly fg_green="$(tput setaf 2 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly fg_magenta="$(tput setaf 5 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly fg_red="$(tput setaf 1 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly fg_white="$(tput setaf 7 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly fg_yellow="$(tput setaf 3 2> /dev/null || true)"
        printf '%b' "$ta_none"

        # Background codes
        readonly bg_black="$(tput setab 0 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly bg_blue="$(tput setab 4 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly bg_cyan="$(tput setab 6 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly bg_green="$(tput setab 2 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly bg_magenta="$(tput setab 5 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly bg_red="$(tput setab 1 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly bg_white="$(tput setab 7 2> /dev/null || true)"
        printf '%b' "$ta_none"
        readonly bg_yellow="$(tput setab 3 2> /dev/null || true)"
        printf '%b' "$ta_none"
    else
        # Text attributes
        readonly ta_bold=''
        readonly ta_uscore=''
        readonly ta_blink=''
        readonly ta_reverse=''
        readonly ta_conceal=''

        # Foreground codes
        readonly fg_black=''
        readonly fg_blue=''
        readonly fg_cyan=''
        readonly fg_green=''
        readonly fg_magenta=''
        readonly fg_red=''
        readonly fg_white=''
        readonly fg_yellow=''

        # Background codes
        readonly bg_black=''
        readonly bg_blue=''
        readonly bg_cyan=''
        readonly bg_green=''
        readonly bg_magenta=''
        readonly bg_red=''
        readonly bg_white=''
        readonly bg_yellow=''
    fi
}

# DESC: Initialise Cron mode
# ARGS: None
# OUTS: $script_output: Path to the file stdout & stderr was redirected to
# RETS: None
function cron_init() {
    if [[ -n ${cron-} ]]; then
        # Redirect all output to a temporary file
        script_output="$(mktemp --tmpdir "$script_name".XXXXX)"
        readonly script_output
        exec 3>&1 4>&2 1> "$script_output" 2>&1
    fi
}

# DESC: Acquire script lock
# ARGS: $1 (optional): Scope of script execution lock (system or user)
# OUTS: $script_lock: Path to the directory indicating we have the script lock
# RETS: None
# NOTE: This lock implementation is extremely simple but should be reliable
#       across all platforms. It does *not* support locking a script with
#       symlinks or multiple hardlinks as there's no portable way of doing so.
#       If the lock was acquired it's automatically released on script exit.
function lock_init() {
    local lock_dir
    if [[ $1 = 'system' ]]; then
        lock_dir="/tmp/$script_name.lock"
    elif [[ $1 = 'user' ]]; then
        lock_dir="/tmp/$script_name.$UID.lock"
    else
        script_exit 'Missing or invalid argument to lock_init()!' 2
    fi

    if mkdir "$lock_dir" 2> /dev/null; then
        readonly script_lock="$lock_dir"
        verbose_print "Acquired script lock: $script_lock"
    else
        script_exit "Unable to acquire script lock: $lock_dir" 1
    fi
}

# DESC: Pretty print the provided string
# ARGS: $1 (required): Message to print (defaults to a green foreground)
#       $2 (optional): Colour to print the message with. This can be an ANSI
#                      escape code or one of the prepopulated colour variables.
#       $3 (optional): Set to any value to not append a new line to the message
# OUTS: None
# RETS: None
function pretty_print() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to pretty_print()!' 2
    fi

    if [[ -z ${no_colour-} ]]; then
        if [[ -n ${2-} ]]; then
            printf '%b' "$2"
        else
            printf '%b' "$fg_green"
        fi
    fi

    # Print message & reset text attributes
    if [[ -n ${3-} ]]; then
        printf '%s%b' "$1" "$ta_none"
    else
        printf '%s%b\n' "$1" "$ta_none"
    fi
}

# DESC: Only pretty_print() the provided string if verbose mode is enabled
# ARGS: $@ (required): Passed through to pretty_print() function
# OUTS: None
# RETS: None
function verbose_print() {
    if [[ -n ${verbose-} ]]; then
        pretty_print "$@"
    fi
}

# DESC: Combines two path variables and removes any duplicates
# ARGS: $1 (required): Path(s) to join with the second argument
#       $2 (optional): Path(s) to join with the first argument
# OUTS: $build_path: The constructed path
# RETS: None
# NOTE: Heavily inspired by: https://unix.stackexchange.com/a/40973
function build_path() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to build_path()!' 2
    fi

    local new_path path_entry temp_path

    temp_path="$1:"
    if [[ -n ${2-} ]]; then
        temp_path="$temp_path$2:"
    fi

    new_path=
    while [[ -n $temp_path ]]; do
        path_entry="${temp_path%%:*}"
        case "$new_path:" in
            *:"$path_entry":*) ;;
            *)
                new_path="$new_path:$path_entry"
                ;;
        esac
        temp_path="${temp_path#*:}"
    done

    # shellcheck disable=SC2034
    build_path="${new_path#:}"
}

# DESC: Check a binary exists in the search path
# ARGS: $1 (required): Name of the binary to test for existence
#       $2 (optional): Set to any value to treat failure as a fatal error
# OUTS: None
# RETS: 0 (true) if dependency was found, otherwise 1 (false) if failure is not
#       being treated as a fatal error.
function check_binary() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to check_binary()!' 2
    fi

    if ! command -v "$1" > /dev/null 2>&1; then
        if [[ -n ${2-} ]]; then
            script_exit "Missing dependency: Couldn't locate $1." 1
        else
            verbose_print "Missing dependency: $1" "${fg_red-}"
            return 1
        fi
    fi

    verbose_print "Found dependency: $1"
    return 0
}

# DESC: Validate we have superuser access as root (via sudo if requested)
# ARGS: $1 (optional): Set to any value to not attempt root access via sudo
# OUTS: None
# RETS: 0 (true) if superuser credentials were acquired, otherwise 1 (false)
function check_superuser() {
    local superuser
    if [[ $EUID -eq 0 ]]; then
        superuser=true
    elif [[ -z ${1-} ]]; then
        # shellcheck disable=SC2310
        if check_binary sudo; then
            verbose_print 'Sudo: Updating cached credentials ...'
            if ! sudo -v; then
                verbose_print "Sudo: Couldn't acquire credentials ..." \
                    "${fg_red-}"
            else
                local test_euid
                test_euid="$(sudo -H -- "$BASH" -c 'printf "%s" "$EUID"')"
                if [[ $test_euid -eq 0 ]]; then
                    superuser=true
                fi
            fi
        fi
    fi

    if [[ -z ${superuser-} ]]; then
        verbose_print 'Unable to acquire superuser credentials.' "${fg_red-}"
        return 1
    fi

    verbose_print 'Successfully acquired superuser credentials.'
    return 0
}

# DESC: Run the requested command as root (via sudo if requested)
# ARGS: $1 (optional): Set to zero to not attempt execution via sudo
#       $@ (required): Passed through for execution as root user
# OUTS: None
# RETS: None
function run_as_root() {
    if [[ $# -eq 0 ]]; then
        script_exit 'Missing required argument to run_as_root()!' 2
    fi

    if [[ ${1-} =~ ^0$ ]]; then
        local skip_sudo=true
        shift
    fi

    if [[ $EUID -eq 0 ]]; then
        "$@"
    elif [[ -z ${skip_sudo-} ]]; then
        sudo -H -- "$@"
    else
        script_exit "Unable to run requested command as root: $*" 1
    fi
}

# DESC: Check if the API key has been set
# ARGS: None
# OUTS: None
# RETS: None
function check_api_key() {
    if [[ ! -v api_key ]]; then
        if [[ -n "${WF_API_KEY:-}" ]]; then
            api_key="$WF_API_KEY"
        else
            script_exit 'WF API key is not set. Please provide it via the -k parameter or the WF_API_KEY environment variable.' 1
        fi
    fi
}

# DESC: Usage help
# ARGS: None
# OUTS: None
# RETS: None
function script_usage() {
    cat << EOF

wildfire.sh - A cli client for the Palo Alto Networks WildFire API

Usage:
    ./$script_name [OPTIONS] [COMMAND] [COMMAND_ARGS]

Commands:
    get-verdict [HASH]          Get the verdict for a file hash (md5 or sha256 hexdigest)
    submit-file [FILE_PATH]     Submit a file to the WildFire API
    get-sample [HASH]           Get the sample file for a given hash
    get-test-file [TYPE]        Get a test file of the specified type [pe, macos, apk, elf]
    get-report [HASH] [FORMAT]  Get the report for a file hash in the specified format [xml, pdf, maec]
    submit-url [URL]            Submit a URL to the WildFire API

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

EOF
}

# DESC: Parameter parser
# ARGS: $@ (optional): Arguments provided to the script
# OUTS: Variables indicating command-line parameters and options
# RETS: None
function parse_params() {
    local param
    while [[ $# -gt 0 ]]; do
        param="$1"
        shift
        case $param in
            # Options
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
                api_key="$1"
                shift
                ;;
            -r | --raw)
                raw_output=true
                ;;
            # Commands
            get-verdict) 
                get_verdict=true
                if [[ -z "${1:-}" ]]; then
                    script_exit 'No hash provided for get-verdict command.' 1
                fi
                hash="$1"
                break
                ;;
            submit-file)
                submit_file=true
                if [[ -z "${1:-}" ]]; then
                    script_exit 'No file path provided for submit-file command.' 1
                fi
                file_path="$1"
                break
                ;;
            get-sample)
                get_sample=true
                if [[ -z "${1:-}" ]]; then
                    script_exit 'No hash provided for get-sample command.' 1
                fi
                hash="$1"
                break
                ;;
            get-test-file)
                get_test_file=true
                if [[ -z "${1:-}" ]]; then
                    script_exit 'No file type provided for get-test-file command.' 1
                fi
                file_type="$1"
                output_path="${2:-}"
                break
                ;;
            get-report)
                get_report=true
                if [[ -z "${1:-}" ]]; then
                    script_exit 'No hash provided for get-report command.' 1
                fi
                hash="$1"
                format="${2:-pdf}"
                break
                ;;
            submit-url)
                submit_url_cmd=true
                if [[ -z "${1:-}" ]]; then
                    script_exit 'No URL provided for submit-url command.' 1
                fi
                url="$1"
                break
                ;;
            *)
                script_exit "Invalid parameter was provided: $param" 1
                ;;
        esac
    done
}

# DESC: Get the verdict for a file hash
# ARGS: $1 (required): The file hash to get the verdict for
# OUTS: None
# RETS: verdict code
function get_verdict() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to get_verdict()!' 2
    fi
    
    verbose_print "Performing get-verdict for $hash"

    local verdict
    local verdict_code
    verdict=$(fetch_verdict "$1")
    
    if [[ -n ${raw_output-} ]]; then
        pretty_print "$verdict" "${fg_white}"
        return 0
    fi

    verdict_code=$(echo "$verdict" | yq -pxml '.wildfire.get-verdict-info.verdict')
    sha256=$(echo "$verdict" | yq -pxml '.wildfire.get-verdict-info.sha256')
    md5=$(echo "$verdict" | yq -pxml '.wildfire.get-verdict-info.md5')
    pretty_print "Verdict" "${fg_white-}${ta_bold-}"
    pretty_print "MD5:     $md5" "${fg_white}"
    pretty_print "SHA256:  $sha256" "${fg_white}"
    pretty_print "Verdict: " "${fg_white}" true
    case $verdict_code in
        0)
            pretty_print "Benign" "${fg_green-}" 1
            ;;
        1)
            pretty_print "Malware" "${fg_red-}" 1
            ;;
        2)
            pretty_print "Grayware" "${fg_red-}" 1
            ;;
        4)
            pretty_print "Phishing" "${fg_magenta-}" 1
            ;;
        5)
            pretty_print "C2" "${fg_red-}" 1
            ;;
        -100)
            pretty_print "Pending" "${fg_blue-}" 1
            ;;
        -101)
            pretty_print "error" "${fg_yellow-}" 1
            ;;
        -103)
            pretty_print "invalid hash value" "${fg_yellow-}" 1
            ;;
        *)
            pretty_print "Unknown" "${fg_yellow-}" 1
            ;;
    esac
    pretty_print " ($verdict_code)" "${fg_white}" 1

    return "$verdict_code"
}

# DESC: Fetch the verdict for a file hash from the WildFire API
# ARGS: $1 (required): The file hash to get the verdict for
# OUTS: None
# RETS: Raw XML response from the API
function fetch_verdict() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to fetch_verdict()!' 2
    fi

    curl -s -F "apikey=$api_key" -F "hash=$1" "https://wildfire.paloaltonetworks.com/publicapi/get/verdict"
}

# DESC: Submit a file to the WildFire API
# ARGS: $1 (required): The file path to submit
# OUTS: None
# RETS: None
function submit_file() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to submit_file()!' 2
    fi

    local file_path="$1"
    verbose_print "Submitting file $file_path to WildFire API"

    local response
    response=$(curl -s -F "apikey=$api_key" -F "file=@$file_path" "https://wildfire.paloaltonetworks.com/publicapi/submit/file")

    if [[ -n ${raw_output-} ]]; then
        pretty_print "$response" "${fg_white}"
        return 0
    fi

    local url filetype filename sha256 md5 size
    url=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.url')
    filetype=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.filetype')
    filename=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.filename')
    sha256=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.sha256')
    md5=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.md5')
    size=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.size')

    pretty_print "Upload File Info" "${fg_white-}${ta_bold-}"
    pretty_print "URL:       $url" "${fg_white}"
    pretty_print "File Type: $filetype" "${fg_white}"
    pretty_print "File Name: $filename" "${fg_white}"
    pretty_print "SHA256:    $sha256" "${fg_white}"
    pretty_print "MD5:       $md5" "${fg_white}"
    pretty_print "Size:      $size bytes" "${fg_white}"
}

# DESC: Submit a URL to the WildFire API
# ARGS: $1 (required): The URL to submit
# OUTS: None
# RETS: None
function submit_url() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to submit_url()!' 2
    fi
    local url="$1"
    verbose_print "Submitting URL $url to WildFire API"

    # Check if URL ends with a known extension
    local filename context_param
    filename="${url##*/}"
    if [[ "$filename" =~ \.(pdf|js|vbs|ps1|sh|pl|bat|csv|slk|iqy|cmd|hta|py|pyc|html|xml|asp|aspx|exe)$ ]]; then
        local json_context="{\"filename\":\"$filename\"}"
        context_param=(-F "context=$(echo -n "$json_context" | base64)")
    fi

    local response
    response=$(curl -s -F "apikey=$api_key" -F "url=$url" "${context_param[@]}" \
      "https://wildfire.paloaltonetworks.com/publicapi/submit/url")

    if [[ -n ${raw_output-} ]]; then
        pretty_print "$response" "${fg_white}"
        return 0
    fi

    local resp_url filetype resp_filename sha256 md5 size
    resp_url=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.url')
    filetype=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.filetype')
    resp_filename=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.filename')
    sha256=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.sha256')
    md5=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.md5')
    size=$(echo "$response" | yq -pxml '.wildfire.upload-file-info.size')

    pretty_print "Upload File Info" "${fg_white-}${ta_bold-}"
    pretty_print "URL:       $resp_url" "${fg_white}"
    pretty_print "File Type: $filetype" "${fg_white}"
    pretty_print "File Name: $resp_filename" "${fg_white}"
    pretty_print "SHA256:    $sha256" "${fg_white}"
    pretty_print "MD5:       $md5" "${fg_white}"
    pretty_print "Size:      $size bytes" "${fg_white}"
}

# DESC: Get the sample file for a given hash
# ARGS: $1 (required): The file hash to get the sample for
# OUTS: None
# RETS: None
function get_sample() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to get_sample()!' 2
    fi

    local hash="$1"
    verbose_print "Fetching sample for hash $hash from WildFire API"

    response=$(curl -s -w "%{http_code}|%{filename_effective}" -JO --clobber -F "apikey=$api_key" -F "hash=$hash" "https://wildfire.paloaltonetworks.com/publicapi/get/sample")
    http_code="${response%%|*}"
    filename="${response##*|}"
    handle_http_status "$http_code"
    pretty_print "Download successful. File saved as: $filename" "${fg_green-}"
}

# DESC: Get a test file of the specified type from the WildFire API
# ARGS: $1 (required): The file type to get the test file for (pe, macos, apk, elf)
#       $2 (optional): The output path to save the test file
# OUTS: None
# RETS: None
function get_test_file() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to get_test_file()!' 2
    fi

    local file_type="$1"
    local output_path="${2:-}"

    case "$file_type" in
        pe|macos|apk|elf)
            verbose_print "Fetching test file for type $file_type from WildFire API"
            ;;
        *)
            script_exit "Invalid file type provided: $file_type" 1
            ;;
    esac

    local url="https://wildfire.paloaltonetworks.com/publicapi/test/$file_type"
    
    if [[ -n "$output_path" ]]; then
        response=$(curl -s -w "%{http_code}|%{filename_effective}" --clobber -o "$output_path" "$url")
    else
        response=$(curl -s -w "%{http_code}|%{filename_effective}" --clobber -JO "$url")
    fi
    http_code="${response%%|*}"
    filename="${response##*|}"
    handle_http_status "$http_code"
    pretty_print "Download successful. File saved as: $filename" "${fg_green-}"
}

# DESC: Get the report for a file hash
# ARGS: $1 (required): The file hash to get the report for
#       $2 (optional): The format of the report (xml, pdf, maec)
# OUTS: None
# RETS: None
function get_report() {
    if [[ $# -lt 1 ]]; then
        script_exit 'Missing required argument to get_report()!' 2
    fi

    local hash="$1"
    local format="${2:-xml}"
    verbose_print "Fetching report for hash $hash in format $format from WildFire API"

    response=$(curl -s -w "%{http_code}|%{filename_effective}" -o "$hash"."$format" --clobber -F "apikey=$api_key" -F "hash=$hash" -F "format=$format" "https://wildfire.paloaltonetworks.com/publicapi/get/report")
    http_code="${response%%|*}"
    filename="${response##*|}"
    # Delete file if download failed (it will be an xml-formatted error message)
    if [[ "$http_code" -ne 200 ]]; then
        rm -f "$hash"."$format"
    fi
    handle_http_status "$http_code"
    pretty_print "Download successful. File saved as: $filename" "${fg_green-}"
}

# DESC: Handle HTTP status codes from API responses
# ARGS: $1 (required): HTTP status code
# OUTS: None
# RETS: None
function handle_http_status() {
    local http_code="$1"
    case "$http_code" in
        200)
            return 0
            ;;
        401)
            script_exit "Error 401: Invalid API key. Ensure that the API key is correct." 1
            ;;
        403)
            script_exit "Error 403: Permission Denied. Ensure your API key has the necessary permissions." 1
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

# DESC: Main control flow
# ARGS: $@ (optional): Arguments provided to the script
# OUTS: None
# RETS: None
function main() {
    trap script_trap_err ERR
    trap script_trap_exit EXIT

    script_init "$@"
    parse_params "$@"
    cron_init
    colour_init
    #lock_init system
    verbose_print "Verbose mode enabled"

    check_binary "curl" true
    check_binary "yq" true
    check_api_key

    verbose_print "Using API key: $api_key"
    if [[ -n ${get_verdict-} ]]; then
        get_verdict "$hash"
    fi

    if [[ -n ${submit_file-} ]]; then
        submit_file "$file_path"
    fi

    if [[ -n ${get_sample-} ]]; then
        get_sample "$hash"
    fi

    if [[ -n ${get_test_file-} ]]; then
        get_test_file "$file_type" "$output_path"
    fi

    if [[ -n ${get_report-} ]]; then
        get_report "$hash" "$format"
    fi

    if [[ -n ${submit_url_cmd-} ]]; then
        submit_url "$url"
    fi

}

# Invoke main with args if not sourced
# Approach via: https://stackoverflow.com/a/28776166/8787985
if ! (return 0 2> /dev/null); then
    main "$@"
fi