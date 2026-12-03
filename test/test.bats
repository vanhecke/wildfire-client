bats_require_minimum_version 1.5.0

# Fixtures. Verdicts belong to WildFire and can change, so a failure here can
# mean a fixture was reclassified rather than a client bug.
MALWARE_SHA256=afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
MALWARE_MD5=0e4e3c2d84a9bc726a50b3c91346fbb1
# The pdf995 sample PDF, which is also the submit-file example in the API docs
BENIGN_SHA256=ebb031c3945e884e695dbc63c52a5efcd075375046c49729980073585ee13c52
UNKNOWN_SHA256=0000000000000000000000000000000000000000000000000000000000000000
# A malware sample the test credentials may download. Its file name is its hash.
SAMPLE_SHA256=19c20b84bd28cc534ea649747488dff45cb53539aaedc936ee2854f93cd6e368
PDF_URL=https://www.pdf995.com/samples/pdf.pdf
WEB_PAGE=https://www.paloaltonetworks.com/
# WildFire has web artifacts for this page, the example in the API docs
ARTIFACTS_URL=http://www.google.com

setup_file() {
  # Take credentials from the repo's .env file unless the environment has some
  local env_file="$BATS_TEST_DIRNAME/../.env"
  if [[ -z ${WF_API_KEY-}${WF_CLIENT_ID-}${WF_ACCESS_TOKEN-} && -f $env_file ]]; then
    set -a
    source "$env_file"
    set +a
  fi
}

setup() {
  load 'test_helper/bats-support/load'
  load 'test_helper/bats-assert/load'
  load 'test_helper/bats-file/load'

  PATH="$BATS_TEST_DIRNAME/..:$PATH"
  script="$BATS_TEST_DIRNAME/../wildfire.sh"

  # Tests that call the API share one access token. Offline tests skip it, so
  # they run without a network.
  if [[ " ${BATS_TEST_TAGS[*]-} " != *" offline "* ]]; then
    use_shared_token
  fi

  # Downloads land in a directory that bats removes after each test
  cd "$BATS_TEST_TMPDIR"
}

# With a service account, the tests share one access token instead of each
# fetching their own. The first test that needs it fetches it. Without a
# service account, the tests use WF_API_KEY.
use_shared_token() {
  local token_file="$BATS_FILE_TMPDIR/access-token"
  if [[ -n ${WF_ACCESS_TOKEN-} || -z ${WF_CLIENT_ID-} || -z ${WF_CLIENT_SECRET-} ]]; then
    return 0
  fi
  if [[ ! -s $token_file ]]; then
    (umask 077 && "$script" get-token >"$token_file")
  fi
  WF_ACCESS_TOKEN="$(<"$token_file")"
  export WF_ACCESS_TOKEN
}

require_service_account() {
  if [[ -z ${WF_CLIENT_ID-} || -z ${WF_CLIENT_SECRET-} ]]; then
    skip "needs WF_CLIENT_ID and WF_CLIENT_SECRET"
  fi
}

require_api_key() {
  if [[ -z ${WF_API_KEY-} ]]; then
    skip "needs WF_API_KEY"
  fi
}

# The slow tests wait for WildFire to analyse samples, 15 to 20 minutes
require_slow() {
  if [[ -z ${WF_SLOW_TESTS-} ]]; then
    skip "set WF_SLOW_TESTS=1 to run"
  fi
}

# A URL that WildFire has never analysed
never_analysed_url() {
  printf 'https://wildfire-client-test.invalid/%s%s\n' "$RANDOM" "$RANDOM"
}

# Run wildfire.sh with only an API key, so the request uses the apikey field
run_with_api_key() {
  run env -u WF_ACCESS_TOKEN -u WF_CLIENT_ID -u WF_CLIENT_SECRET wildfire.sh "$@"
}

# Assert that a download reported "File saved as: NAME" with NAME ending in
# the given extension, and that the file exists. Sets $saved_file to NAME.
assert_saved_file() {
  local pattern="File saved as: (.*\\.$1)\$"
  [[ $output =~ $pattern ]]
  saved_file="${BASH_REMATCH[1]}"
  assert_file_exist "$saved_file"
}

# Assert that the working directory holds no files
assert_no_files() {
  assert_equal "$(ls -A)" ""
}

# ----------------------------------------------------------------------------
# Usage and options

# bats test_tags=offline
@test "can run our script" {
  run wildfire.sh --help
  assert_output --partial "A cli client for the Palo Alto Networks WildFire API"
}

# bats test_tags=offline
@test "the README usage block matches --help" {
  local readme
  readme="$(sed -n '/^\$ \.\/wildfire\.sh --help$/,/^```$/p' "$BATS_TEST_DIRNAME/../README.md" | sed '1d;$d')"
  run wildfire.sh --help
  assert_success
  assert_equal "$output" "$readme"
}

# bats test_tags=offline
@test "--version and -V print a semantic version" {
  run wildfire.sh --version
  assert_success
  assert_output --regexp '^wildfire\.sh [0-9]+\.[0-9]+\.[0-9]+$'
  run wildfire.sh -V
  assert_success
  assert_output --regexp '^wildfire\.sh [0-9]+\.[0-9]+\.[0-9]+$'
}

# bats test_tags=offline
@test "CHANGELOG.md has a section for the script version" {
  local version
  version="$(wildfire.sh --version)"
  version="${version#wildfire.sh }"
  run grep -c "^## ${version//./\\.} - [0-9]\{4\}-[0-9]\{2\}-[0-9]\{2\}$" "$BATS_TEST_DIRNAME/../CHANGELOG.md"
  assert_success
  assert_output 1
}

# bats test_tags=offline
@test "can run our script with a bad argument" {
  run wildfire.sh --bad-argument
  assert_failure
  assert_output --partial "Invalid parameter was provided"
}

# bats test_tags=offline
@test "no command prints usage and fails" {
  run wildfire.sh
  assert_failure 1
  assert_output --partial "Usage:"
}

# bats test_tags=offline
@test "an unknown command fails" {
  run wildfire.sh -k offline get-everything
  assert_failure 1
  assert_output --partial "Invalid command was provided: get-everything"
}

# bats test_tags=offline
@test "an unknown region fails with the list of regions" {
  run wildfire.sh -k offline --region bogus get-verdict "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Invalid region: bogus. Use global or one of: eu jp"
}

# bats test_tags=offline
@test "--region needs a value" {
  run wildfire.sh --region
  assert_failure 1
  assert_output --partial "No value provided for --region."
}

# bats test_tags=offline
@test "--region and WF_REGION pick the regional API URL" {
  run wildfire.sh -v --region eu get-test-file bogus
  assert_failure 1
  assert_output --partial "Using the WildFire API at https://eu.wildfire.paloaltonetworks.com/publicapi"

  run env WF_REGION=jp wildfire.sh -v get-test-file bogus
  assert_output --partial "Using the WildFire API at https://jp.wildfire.paloaltonetworks.com/publicapi"

  run env WF_REGION=jp wildfire.sh -v --region global get-test-file bogus
  assert_output --partial "Using the WildFire API at https://wildfire.paloaltonetworks.com/publicapi"
}

@test "--region eu downloads a test file from the EU cloud without credentials" {
  run env -u WF_API_KEY -u WF_ACCESS_TOKEN -u WF_CLIENT_ID -u WF_CLIENT_SECRET wildfire.sh --region eu get-test-file pe
  assert_success
  assert_file_exist "wildfire-test-pe-file.exe"
}

@test "--region eu works with the same credentials as the global cloud" {
  run wildfire.sh -v -nc --region eu get-verdict "$MALWARE_SHA256"
  assert_failure 3
  assert_output --partial "Using the WildFire API at https://eu.wildfire.paloaltonetworks.com/publicapi"
  assert_output --partial "Malware"
}

# bats test_tags=offline
@test "an unknown agent fails" {
  run wildfire.sh -k offline --agent bogus get-verdict "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Invalid agent: bogus. Use pcc or prismaaccessapi."

  run env WF_AGENT=bogus wildfire.sh -k offline get-verdict "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Invalid agent: bogus."
}

@test "--agent is ignored with an access token" {
  require_service_account
  run wildfire.sh -v -nc --agent pcc get-verdict "$MALWARE_SHA256"
  assert_failure 3
  assert_output --partial "Ignoring --agent pcc"
  assert_output --partial "Malware"
}

@test "--agent with an ordinary API key: the API ignores the agent" {
  require_api_key
  run_with_api_key -v -nc --agent pcc get-verdict "$MALWARE_SHA256"
  assert_failure 3
  assert_output --partial "Sending the API key type: pcc"
  assert_output --partial "Malware"
}

# ----------------------------------------------------------------------------
# Authentication

@test "get-token prints only an access token on stdout" {
  require_service_account
  run --separate-stderr env -u WF_ACCESS_TOKEN wildfire.sh -v get-token
  assert_success
  assert_output --regexp '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$'
  [[ $stderr == *"Got an access token valid for"* ]]
}

@test "get-token with a wrong client secret fails" {
  require_service_account
  run env -u WF_ACCESS_TOKEN WF_CLIENT_SECRET=wrong-secret wildfire.sh get-token
  assert_failure 1
  assert_output --partial "from the authentication service"
}

@test "get-token with a wrong TSG-ID fails" {
  require_service_account
  run env -u WF_ACCESS_TOKEN WF_TSG_ID=1 wildfire.sh get-token
  assert_failure 1
  assert_output --partial "from the authentication service"
}

# bats test_tags=offline
@test "get-token without a service account fails" {
  run env -u WF_CLIENT_ID -u WF_CLIENT_SECRET wildfire.sh get-token
  assert_failure 1
  assert_output --partial "get-token needs WF_CLIENT_ID and WF_CLIENT_SECRET."
}

@test "get-verdict with the service account" {
  require_service_account
  run env -u WF_ACCESS_TOKEN wildfire.sh -nc get-verdict "$MALWARE_SHA256"
  assert_failure 3
  assert_output --partial "Malware"
}

@test "get-verdict with an API key" {
  require_api_key
  run_with_api_key -nc get-verdict "$MALWARE_SHA256"
  assert_failure 3
  assert_output --partial "Malware"
}

@test "-k takes precedence over an access token" {
  run env WF_ACCESS_TOKEN=invalid wildfire.sh -k invalid get-verdict "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Error 401: Invalid API key"
}

@test "an invalid WF_ACCESS_TOKEN without a service account fails" {
  run env -u WF_CLIENT_ID -u WF_CLIENT_SECRET WF_ACCESS_TOKEN=invalid wildfire.sh get-verdict "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Error 401: The API rejected WF_ACCESS_TOKEN"
}

@test "an invalid WF_ACCESS_TOKEN is replaced from the service account" {
  require_service_account
  run env WF_ACCESS_TOKEN=invalid wildfire.sh -v -nc get-verdict "$MALWARE_SHA256"
  assert_failure 3
  assert_output --partial "Retrying with a new one"
  assert_output --partial "Malware"
}

# bats test_tags=offline
@test "no credentials fails with a hint" {
  run env -u WF_API_KEY -u WF_ACCESS_TOKEN -u WF_CLIENT_ID -u WF_CLIENT_SECRET wildfire.sh get-verdict "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "No credentials set"
}

# bats test_tags=offline
@test "a client ID without a secret fails" {
  run env -u WF_API_KEY -u WF_ACCESS_TOKEN -u WF_CLIENT_SECRET WF_CLIENT_ID=someone wildfire.sh get-verdict "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Set both WF_CLIENT_ID and WF_CLIENT_SECRET"
}

# ----------------------------------------------------------------------------
# get-verdict

@test "get-verdict with raw output using sha256" {
  run wildfire.sh --raw get-verdict "$MALWARE_SHA256"
  assert_failure 3
  assert_output --partial "<get-verdict-info>"
}

@test "get-verdict with raw output using md5" {
  run wildfire.sh --raw get-verdict "$MALWARE_MD5"
  assert_failure 3
  assert_output --partial "<get-verdict-info>"
}

@test "get-verdict with parsed output using md5" {
  run wildfire.sh -nc get-verdict "$MALWARE_MD5"
  assert_failure 3
  assert_output --partial "Malware"
}

@test "get-verdict with parsed output using sha256" {
  run wildfire.sh -nc get-verdict "$MALWARE_SHA256"
  assert_failure 3
  assert_output --partial "Malware"
}

@test "get-verdict with a benign hash" {
  run wildfire.sh -nc get-verdict "$BENIGN_SHA256"
  assert_success
  assert_output --partial "Benign (0)"
}

@test "get-verdict with unknown hash" {
  run wildfire.sh -nc get-verdict "$UNKNOWN_SHA256"
  assert_failure 4
  assert_output --partial "Unknown (-102)"
}

@test "get-verdict with invalid hash" {
  run wildfire.sh get-verdict invalidhash
  assert_failure 1
  assert_output --partial "Error 421: Invalid Argument"
}

# bats test_tags=offline
@test "get-verdict needs a hash" {
  run wildfire.sh -k offline get-verdict
  assert_failure 1
  assert_output --partial "No hash provided for get-verdict command."
}

# bats test_tags=offline
@test "get-verdict rejects an unknown option" {
  run wildfire.sh -k offline get-verdict --bogus "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Invalid option for get-verdict: --bogus"
}

# bats test_tags=offline
@test "options after the arguments of a command fail instead of being ignored" {
  touch sample.exe
  run wildfire.sh -k offline submit-file sample.exe --password infected
  assert_failure 1
  assert_output --partial "Put options before the arguments of submit-file: --password"

  run wildfire.sh -k offline submit-file sample.exe --unless-verdict
  assert_failure 1
  assert_output --partial "Put options before the arguments of submit-file: --unless-verdict"

  run wildfire.sh -k offline get-verdict --submit-and-wait sample.exe --timeout 60
  assert_failure 1
  assert_output --partial "Put options before the arguments of get-verdict: --timeout"

  run wildfire.sh -k offline get-sample "$MALWARE_SHA256" -v
  assert_failure 1
  assert_output --partial "Put options before the arguments of get-sample: -v"
}

# bats test_tags=offline
@test "extra arguments fail instead of being ignored" {
  run wildfire.sh -k offline get-report "$MALWARE_SHA256" xml extra
  assert_failure 1
  assert_output --partial "Too many arguments for get-report: extra"

  run wildfire.sh -k offline get-verdict "$MALWARE_SHA256" "$MALWARE_MD5"
  assert_failure 1
  assert_output --partial "Too many arguments for get-verdict: $MALWARE_MD5"
}

# bats test_tags=offline
@test "a command name with a space in it fails" {
  run wildfire.sh -k offline "get-verdict get-sample"
  assert_failure 1
  assert_output --partial "Invalid command was provided: get-verdict get-sample"
}

# bats test_tags=offline
@test "an exported temp_file is not removed on exit" {
  touch victim.txt
  run env temp_file="$PWD/victim.txt" wildfire.sh --help
  assert_success
  assert_file_exist victim.txt
}

# bats test_tags=offline
@test "get-token ignores WF_REGION" {
  run env -u WF_CLIENT_ID -u WF_CLIENT_SECRET WF_REGION=bogus wildfire.sh get-token
  assert_failure 1
  assert_output --partial "get-token needs WF_CLIENT_ID and WF_CLIENT_SECRET."
}

# ----------------------------------------------------------------------------
# get-verdict --url

@test "get-verdict --url with parsed output" {
  run wildfire.sh -nc get-verdict --url "$WEB_PAGE"
  assert_success
  assert_output --partial "URL:      $WEB_PAGE"
  assert_output --partial "Benign (0)"
}

@test "get-verdict --url with raw output" {
  run wildfire.sh --raw get-verdict --url "$WEB_PAGE"
  assert_success
  assert_output --partial "<get-verdict-info>"
  assert_output --partial "<url>$WEB_PAGE</url>"
}

@test "get-verdict --url for a page WildFire never analysed is not called benign" {
  # WildFire answers with the verdict of a parent URL and marks it as no
  # longer valid
  run wildfire.sh -nc get-verdict --url "$(never_analysed_url)"
  assert_failure 4
  assert_output --partial "Valid:    No"
  assert_output --partial "WildFire marks this verdict as no longer valid"
}

@test "get-verdict --url with something that is not a URL" {
  run wildfire.sh -nc get-verdict --url "not a url"
  assert_failure 4
  assert_output --partial "Unknown (-102)"
}

# bats test_tags=offline
@test "get-verdict --url needs a value" {
  run wildfire.sh -k offline get-verdict --url
  assert_failure 1
  assert_output --partial "No value provided for --url."
}

# bats test_tags=offline
@test "get-verdict takes either a hash or --url" {
  run wildfire.sh -k offline get-verdict --url "$WEB_PAGE" "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Pass either a hash or --url URL, not both."
}

# bats test_tags=offline
@test "get-verdict takes either --url or --submit-and-wait" {
  touch sample.exe
  run wildfire.sh -k offline get-verdict --url "$WEB_PAGE" --submit-and-wait sample.exe
  assert_failure 1
  assert_output --partial "Use either --url or --submit-and-wait, not both."
}

# ----------------------------------------------------------------------------
# get-verdict --submit-and-wait

@test "get-verdict --submit-and-wait returns at once for a known file" {
  wildfire.sh get-sample "$SAMPLE_SHA256"
  run wildfire.sh -v -nc get-verdict --submit-and-wait "$SAMPLE_SHA256.exe.000"
  assert_failure 3
  assert_output --partial "Malware"
  refute_output --partial "Submitted"
}

@test "get-verdict --submit-and-wait submits an unknown file and gives up at the timeout" {
  wildfire.sh get-test-file pe test.exe
  run --separate-stderr wildfire.sh -nc get-verdict --submit-and-wait --timeout 0 test.exe
  assert_failure 4
  assert_output --partial "Verdict:"
  [[ $stderr == *"Submitted test.exe"* ]]
  [[ $stderr == *"No verdict after 0 seconds."* ]]
}

@test "get-verdict --submit-and-wait with a file WildFire cannot analyse" {
  head -c 1024 /dev/urandom >random.bin
  run wildfire.sh -nc get-verdict --submit-and-wait --timeout 0 random.bin
  assert_failure 1
  assert_output --partial "Error 418"
}

# bats test_tags=offline
@test "get-verdict --submit-and-wait needs a file" {
  run wildfire.sh -k offline get-verdict --submit-and-wait
  assert_failure 1
  assert_output --partial "No file provided for get-verdict --submit-and-wait."

  run wildfire.sh -k offline get-verdict --submit-and-wait missing.exe
  assert_failure 1
  assert_output --partial "File not found: missing.exe"
}

# bats test_tags=offline
@test "get-verdict --submit-and-wait reads a timeout with a leading zero as base 10" {
  run wildfire.sh -k offline get-verdict --submit-and-wait --timeout 08 missing.exe
  assert_failure 1
  assert_output --partial "File not found: missing.exe"
}

# bats test_tags=offline
@test "get-verdict --submit-and-wait rejects a timeout that is not a number" {
  touch sample.exe
  run wildfire.sh -k offline get-verdict --submit-and-wait --timeout soon sample.exe
  assert_failure 1
  assert_output --partial "Invalid timeout: soon. Use a number of seconds."
}

# bats test_tags=offline
@test "--timeout and --password need --submit-and-wait" {
  run wildfire.sh -k offline get-verdict --timeout 5 "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "--timeout and --password only work with --submit-and-wait."

  run wildfire.sh -k offline get-verdict --password secret "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "--timeout and --password only work with --submit-and-wait."

  run wildfire.sh -k offline get-verdict --password "" "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "--timeout and --password only work with --submit-and-wait."
}

# ----------------------------------------------------------------------------
# get-verdicts

@test "get-verdicts with known malware and an unknown hash" {
  printf '%s\n' "$MALWARE_SHA256" "$MALWARE_MD5" "$UNKNOWN_SHA256" >hashes.txt
  run wildfire.sh -nc get-verdicts hashes.txt
  assert_failure 3
  assert_output --partial "$MALWARE_SHA256  Malware (1)"
  assert_output --partial "Unknown (-102)"
}

@test "get-verdicts with an API key" {
  require_api_key
  printf '%s\n' "$MALWARE_SHA256" "$UNKNOWN_SHA256" >hashes.txt
  run_with_api_key -nc get-verdicts hashes.txt
  assert_failure 3
  assert_output --partial "Malware (1)"
}

@test "get-verdicts with CRLF line breaks and blank lines" {
  printf '%s\r\n' "$MALWARE_SHA256" "" "  $UNKNOWN_SHA256  " >hashes.txt
  run wildfire.sh -nc get-verdicts hashes.txt
  assert_failure 3
  assert_output --partial "$MALWARE_SHA256  Malware (1)"
  assert_output --partial "Unknown (-102)"
}

@test "get-verdicts with raw output" {
  printf '%s\n' "$MALWARE_SHA256" "$UNKNOWN_SHA256" >hashes.txt
  run wildfire.sh --raw get-verdicts hashes.txt
  assert_failure 3
  assert_output --partial "<get-verdict-info>"
}

@test "get-verdicts with only benign hashes" {
  printf '%s\n' "$BENIGN_SHA256" >hashes.txt
  run wildfire.sh -nc get-verdicts hashes.txt
  assert_success
  assert_output --partial "Benign (0)"
}

@test "get-verdicts with only unknown hashes" {
  printf '%s\n' "$UNKNOWN_SHA256" >hashes.txt
  run wildfire.sh -nc get-verdicts hashes.txt
  assert_failure 4
  assert_output --partial "Unknown (-102)"
}

@test "get-verdicts with only an invalid hash fails the whole request" {
  printf '%s\n' invalidhash >hashes.txt
  run wildfire.sh -nc get-verdicts hashes.txt
  assert_failure 1
  assert_output --partial "Error 422"
}

@test "get-verdicts marks an invalid hash among valid ones" {
  # An invalid hash outranks one without a verdict, and malware outranks both
  printf '%s\n' "$UNKNOWN_SHA256" invalidhash >hashes.txt
  run wildfire.sh -nc get-verdicts hashes.txt
  assert_failure 1
  assert_output --partial "invalidhash"
  assert_output --partial "Invalid hash (-103)"
  assert_output --partial "Unknown (-102)"

  printf '%s\n' "$MALWARE_SHA256" invalidhash >hashes.txt
  run wildfire.sh -nc get-verdicts hashes.txt
  assert_failure 3
  assert_output --partial "Malware (1)"
  assert_output --partial "Invalid hash (-103)"
}

# bats test_tags=offline
@test "get-verdicts needs a file with 1 to 500 hashes" {
  run wildfire.sh -k offline get-verdicts
  assert_failure 1
  assert_output --partial "No file provided for get-verdicts command."

  run wildfire.sh -k offline get-verdicts missing.txt
  assert_failure 1
  assert_output --partial "File not found: missing.txt"

  printf '\n  \n' >empty.txt
  run wildfire.sh -k offline get-verdicts empty.txt
  assert_failure 1
  assert_output --partial "No hashes in empty.txt."

  local i
  for ((i = 0; i < 501; i++)); do
    printf '%s\n' "$UNKNOWN_SHA256"
  done >big.txt
  run wildfire.sh -k offline get-verdicts big.txt
  assert_failure 1
  assert_output --partial "get-verdicts takes at most 500 hashes. big.txt has 501."
}

# ----------------------------------------------------------------------------
# submit-file

@test "submit-file with raw output" {
  wildfire.sh get-test-file pe test.exe
  run wildfire.sh --raw submit-file test.exe
  assert_success
  assert_output --partial "<upload-file-info>"
}

@test "submit-file with parsed output" {
  wildfire.sh get-test-file pe test.exe
  run wildfire.sh -nc submit-file test.exe
  assert_success
  assert_output --partial "PE32 executable"
}

@test "submit-file with a password" {
  wildfire.sh get-test-file pe test.exe
  run wildfire.sh -nc submit-file --password infected test.exe
  assert_success
  assert_output --partial "PE32 executable"
}

@test "submit-file with a path that holds a comma and a semicolon" {
  mkdir 'odd,dir'
  wildfire.sh get-test-file pe 'odd,dir/te;st.exe'
  run wildfire.sh -nc submit-file 'odd,dir/te;st.exe'
  assert_success
  assert_output --partial "File Name: te;st.exe"
}

@test "submit-file with a file name that starts with a dash" {
  wildfire.sh get-test-file pe ./-test.exe
  run wildfire.sh -nc submit-file -- -test.exe
  assert_success
  assert_output --partial "File Name: -test.exe"
}

@test "submit-file with a file WildFire cannot analyse" {
  head -c 1024 /dev/urandom >random.bin
  run wildfire.sh submit-file random.bin
  assert_failure 1
  assert_output --partial "Error 418"
}

# bats test_tags=offline
@test "submit-file with missing file" {
  run wildfire.sh -k offline submit-file missing.exe
  assert_failure 1
  assert_output --partial "File not found: missing.exe"
}

# bats test_tags=offline
@test "submit-file rejects a password over 256 characters" {
  local password
  password="$(printf 'x%.0s' {1..257})"
  touch sample.exe
  run wildfire.sh -k offline submit-file --password "$password" sample.exe
  assert_failure 1
  assert_output --partial "The password is longer than 256 characters."
}

# bats test_tags=offline
@test "submit-file rejects an unknown option" {
  touch sample.exe
  run wildfire.sh -k offline submit-file --bogus sample.exe
  assert_failure 1
  assert_output --partial "Invalid option for submit-file: --bogus"
}

# ----------------------------------------------------------------------------
# submit-file --unless-verdict

@test "submit-file --unless-verdict skips a known malicious file" {
  wildfire.sh get-sample "$SAMPLE_SHA256"
  run wildfire.sh -nc submit-file --unless-verdict "$SAMPLE_SHA256.exe.000"
  assert_failure 3
  assert_output --partial "Malware"
  refute_output --partial "Upload File Info"
}

@test "submit-file --unless-verdict skips a known benign file" {
  curl -sSfLo pdf.pdf "$PDF_URL"
  assert_equal "$(sha256_of pdf.pdf)" "$BENIGN_SHA256"
  run wildfire.sh -nc submit-file --unless-verdict pdf.pdf
  assert_success
  assert_output --partial "Benign (0)"
  refute_output --partial "Upload File Info"
}

@test "submit-file --unless-verdict submits an unknown file" {
  wildfire.sh get-test-file pe test.exe
  run wildfire.sh --raw submit-file --unless-verdict test.exe
  assert_failure 4
  assert_output --partial "<upload-file-info>"
}

@test "submit-file --unless-verdict with a file WildFire cannot analyse" {
  head -c 1024 /dev/urandom >random.bin
  run wildfire.sh submit-file --unless-verdict random.bin
  assert_failure 1
  assert_output --partial "Error 418"
}

# bats test_tags=offline
@test "submit-file --unless-verdict with a missing file" {
  run wildfire.sh -k offline submit-file --unless-verdict missing.exe
  assert_failure 1
  assert_output --partial "File not found: missing.exe"
}

# bats test_tags=offline
@test "submit-file --unless-verdict without a hash tool fails with a hint" {
  local bin="$BATS_TEST_TMPDIR/bin" tool
  mkdir "$bin"
  for tool in bash basename curl; do
    ln -s "$(command -v "$tool")" "$bin/$tool"
  done
  touch sample.exe
  run env PATH="$bin" "$script" -k offline submit-file --unless-verdict sample.exe
  assert_failure 1
  assert_output --partial "needs sha256sum, shasum or openssl"
}

# ----------------------------------------------------------------------------
# submit-url

@test "submit-url with raw output" {
  run wildfire.sh --raw submit-url "$PDF_URL"
  assert_success
  assert_output --partial "<upload-file-info>"
}

@test "submit-url with parsed output" {
  run wildfire.sh -nc submit-url "$PDF_URL"
  assert_success
  assert_output --partial "Adobe PDF document"
}

@test "submit-url with a host that does not exist" {
  run wildfire.sh submit-url http://wildfire-client-test.invalid/sample.pdf
  assert_failure 1
  assert_output --partial "Error 421: Invalid Argument."
}

# ----------------------------------------------------------------------------
# submit-link and submit-links

@test "submit-link with raw output" {
  run wildfire.sh --raw submit-link "$WEB_PAGE"
  assert_success
  assert_output --partial "<submit-link-info>"
}

@test "submit-link with parsed output" {
  run wildfire.sh -nc submit-link "$WEB_PAGE"
  assert_success
  assert_output --partial "URL:    $WEB_PAGE"
}

@test "submit-link with an empty link" {
  run wildfire.sh submit-link ""
  assert_failure 1
  assert_output --partial "Error 421: Invalid Argument."
}

@test "submit-link accepts text that is not a URL, as the API does" {
  # WildFire puts http:// in front and analyses it
  run wildfire.sh -nc submit-link "not a url"
  assert_success
  assert_output --partial "URL:    http://not a url"
}

@test "submit-links adds the panlnk line to a file without it" {
  printf '%s\n' "$WEB_PAGE" https://docs.paloaltonetworks.com/ >links.txt
  run wildfire.sh -nc submit-links links.txt
  assert_success
  assert_output --partial "URL:    $WEB_PAGE"
  assert_output --partial "URL:    https://docs.paloaltonetworks.com/"
}

@test "submit-links with a panlnk line and CRLF line breaks" {
  printf '%s\r\n' panlnk "$WEB_PAGE" https://docs.paloaltonetworks.com/ >links.txt
  run wildfire.sh --raw submit-links links.txt
  assert_success
  assert_output --partial "<submit-link-info>"
  assert_output --partial "https://docs.paloaltonetworks.com/"
}

@test "submit-links accepts text that is not a URL, as the API does" {
  printf '%s\n' "not a url" >links.txt
  run wildfire.sh -nc submit-links links.txt
  assert_success
  assert_output --partial "URL:    not a url"
}

# bats test_tags=offline
@test "submit-links reads a file whose name starts with a dash" {
  printf '\n \n' >-links.txt
  run wildfire.sh -k offline submit-links -links.txt
  assert_failure 1
  assert_output --partial "No links in -links.txt."
}

# bats test_tags=offline
@test "submit-links needs a file with 1 to 1000 links" {
  run wildfire.sh -k offline submit-links missing.txt
  assert_failure 1
  assert_output --partial "File not found: missing.txt"

  touch empty.txt
  run wildfire.sh -k offline submit-links empty.txt
  assert_failure 1
  assert_output --partial "No links in empty.txt."

  printf 'panlnk\n' >header.txt
  run wildfire.sh -k offline submit-links header.txt
  assert_failure 1
  assert_output --partial "No links in header.txt."

  local i
  for ((i = 0; i < 1001; i++)); do
    printf 'https://example.com/%s\n' "$i"
  done >big.txt
  run wildfire.sh -k offline submit-links big.txt
  assert_failure 1
  assert_output --partial "submit-links takes at most 1000 links. big.txt has 1001."
}

# ----------------------------------------------------------------------------
# get-sample

@test "get-sample with valid hash" {
  run wildfire.sh get-sample "$SAMPLE_SHA256"
  assert_success
  assert_file_exist "$SAMPLE_SHA256.exe.000"
}

@test "get-sample with valid hash but no access to the sample" {
  run wildfire.sh get-sample a8c8535f49c3869518e9d62f95086e5ac36526ea61d4203aa8d2077d33ae9faa
  assert_failure
  assert_output --partial "Error 403: Permission Denied"
}

@test "get-sample with invalid hash" {
  run wildfire.sh get-sample invalidhash
  assert_failure
  assert_output --partial "Error 421: Invalid Argument"
  assert_file_not_exist "sample"
}

@test "get-sample with unknown hash" {
  run wildfire.sh get-sample "$UNKNOWN_SHA256"
  assert_failure 1
  assert_output --partial "Error 404"
  assert_no_files
}

@test "get-sample with a benign hash" {
  run wildfire.sh get-sample "$BENIGN_SHA256"
  assert_failure 1
  assert_output --regexp 'Error 40[34]'
  assert_no_files
}

# ----------------------------------------------------------------------------
# get-pcap

@test "get-pcap with invalid hash" {
  run wildfire.sh get-pcap invalidhash
  assert_failure 1
  assert_output --partial "Error 421"
  assert_no_files
}

@test "get-pcap for an old malware sample is denied" {
  run wildfire.sh get-pcap "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Error 403"
  assert_no_files
}

@test "get-pcap with unknown hash" {
  run wildfire.sh get-pcap "$UNKNOWN_SHA256"
  assert_failure 1
  assert_output --partial "Error 404"
  assert_no_files
}

@test "get-pcap with a platform that does not exist" {
  run wildfire.sh get-pcap "$MALWARE_SHA256" 999
  assert_failure 1
  assert_output --partial "Error 403"
  assert_no_files
}

# bats test_tags=offline
@test "get-pcap rejects a platform that is not a number" {
  run wildfire.sh -k offline get-pcap "$MALWARE_SHA256" win7
  assert_failure 1
  assert_output --partial "Invalid platform: win7. Use a platform number, such as 61."
}

# ----------------------------------------------------------------------------
# get-report

@test "get-report with xml format" {
  run wildfire.sh get-report "$MALWARE_SHA256" xml
  assert_success
  assert_file_exist "$MALWARE_SHA256.xml"
}

@test "get-report with pdf format" {
  run wildfire.sh get-report "$MALWARE_SHA256" pdf
  assert_success
  assert_file_exist "$MALWARE_SHA256.pdf"
}

@test "get-report with maec format" {
  run wildfire.sh get-report ac1f40162a2435537171dbe29feaf3b75ce0d12c86db411259914ad75e689266 maec
  assert_success
  assert_file_exist "ac1f40162a2435537171dbe29feaf3b75ce0d12c86db411259914ad75e689266.maec"
}

@test "get-report with invalid hash" {
  run wildfire.sh get-report invalidhash xml
  assert_failure 1
  assert_output --partial "Error 421"
  assert_no_files
}

@test "get-report with unknown hash" {
  run wildfire.sh get-report "$UNKNOWN_SHA256" xml
  assert_failure 1
  assert_output --partial "Error 404"
  assert_no_files
}

@test "get-report with a format that does not exist" {
  run wildfire.sh get-report "$MALWARE_SHA256" html
  assert_failure 1
  assert_output --regexp 'Error 42[01]'
  assert_no_files
}

# bats test_tags=offline
@test "get-report needs a hash" {
  run wildfire.sh -k offline get-report
  assert_failure 1
  assert_output --partial "No hash provided for get-report command."
}

# ----------------------------------------------------------------------------
# get-report --url

@test "get-report --url prints the JSON report" {
  run --separate-stderr wildfire.sh get-report --url "$WEB_PAGE"
  assert_success
  assert_output --regexp '"success"[[:space:]]*:[[:space:]]*true'
  assert_output --partial '"report"'
}

@test "get-report --url for a page WildFire never analysed gives a best match" {
  run --separate-stderr wildfire.sh get-report --url "$(never_analysed_url)"
  assert_failure 4
  assert_output --regexp '"url_type"[[:space:]]*:[[:space:]]*"best match"'
  [[ $stderr == *"This report is for the best match."* ]]
}

@test "get-report --url with something that is not a URL" {
  # The API answers with an empty report
  run --separate-stderr wildfire.sh get-report --url "not a url"
  assert_failure 4
  assert_output --regexp '"report"[[:space:]]*:[[:space:]]*""'
  [[ $stderr == *"No report yet."* ]]
}

@test "in cron mode, the note for exit 4 is still printed" {
  run wildfire.sh -cr get-report --url "not a url"
  assert_failure 4
  assert_output --partial "No report yet."
  refute_output --partial '"success"'
}

# bats test_tags=offline
@test "get-report takes either a hash or --url" {
  run wildfire.sh -k offline get-report --url "$WEB_PAGE" "$MALWARE_SHA256"
  assert_failure 1
  assert_output --partial "Pass either a hash or --url URL, not both."

  run wildfire.sh -k offline get-report --url
  assert_failure 1
  assert_output --partial "No value provided for --url."
}

# ----------------------------------------------------------------------------
# get-webartifacts

@test "get-webartifacts with screenshots" {
  run wildfire.sh get-webartifacts "$ARTIFACTS_URL" screenshot
  assert_success
  assert_saved_file tgz
  run tar -tzf "$saved_file"
  assert_success
  assert_output --regexp 'screenshot/.+'
}

@test "get-webartifacts with downloaded files" {
  run wildfire.sh get-webartifacts "$ARTIFACTS_URL" download_files
  assert_success
  assert_saved_file tgz
  run tar -tzf "$saved_file"
  assert_success
}

@test "get-webartifacts with all types" {
  run wildfire.sh get-webartifacts "$ARTIFACTS_URL"
  assert_success
  assert_saved_file tgz
  run tar -tzf "$saved_file"
  assert_success
  assert_output --partial "download_files"
  assert_output --partial "screenshot"
}

@test "get-webartifacts for an analysed page without artifacts" {
  run wildfire.sh get-webartifacts "$WEB_PAGE"
  assert_failure 1
  assert_output --partial "Error 404"
  assert_no_files
}

@test "get-webartifacts for a page WildFire never analysed" {
  # The API answers 200 with an empty body
  run wildfire.sh get-webartifacts "$(never_analysed_url)" screenshot,download_files
  assert_failure 4
  assert_output --partial "WildFire has no web artifacts for https://wildfire-client-test.invalid/"
  assert_no_files
}

# bats test_tags=offline
@test "get-webartifacts rejects an unknown type" {
  run wildfire.sh -k offline get-webartifacts "$WEB_PAGE" screenshot,video
  assert_failure 1
  assert_output --partial "Invalid types: screenshot,video."
}

# ----------------------------------------------------------------------------
# get-test-file

@test "get-test-file with valid file type and no credentials" {
  run env -u WF_API_KEY -u WF_ACCESS_TOKEN -u WF_CLIENT_ID -u WF_CLIENT_SECRET wildfire.sh get-test-file pe
  assert_success
  assert_file_exist "wildfire-test-pe-file.exe"
  assert_output --partial "Download successful"
}

@test "get-test-file with valid file type and output path" {
  run wildfire.sh get-test-file apk sample.apk
  assert_success
  assert_file_exist "sample.apk"
  assert_output --partial "Download successful"
}

@test "get-test-file for macos and elf" {
  run wildfire.sh get-test-file macos sample.macho
  assert_success
  assert_file_exist "sample.macho"

  run wildfire.sh get-test-file elf sample.elf
  assert_success
  assert_file_exist "sample.elf"
}

@test "get-test-file to a device does not remove the device" {
  run wildfire.sh get-test-file pe /dev/null
  assert_success
  assert_output --partial "File saved as: /dev/null"
  [[ -c /dev/null ]]
}

@test "get-test-file to a directory that does not exist" {
  run wildfire.sh get-test-file pe missing/test.exe
  assert_failure 1
  assert_output --partial "curl:"
}

# bats test_tags=offline
@test "get-test-file with invalid file type" {
  run wildfire.sh get-test-file invalidtype
  assert_failure
  assert_output --partial "Invalid file type provided"
}

# ----------------------------------------------------------------------------
# Helpers, tested by sourcing the script

# bats test_tags=offline
@test "hash_file computes the SHA256 of a file" {
  printf abc >abc.txt
  cp abc.txt ./-abc.txt
  run bash -c 'source "$1"; hash_file abc.txt; echo "$file_sha256"; hash_file -abc.txt; echo "$file_sha256"' _ "$script"
  assert_success
  assert_output "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
}

# bats test_tags=offline
@test "next_xml_block walks a list of elements" {
  run bash -c 'source "$1"
    xml_rest="<w><a>1</a><b>x</b><a>2</a><a>3</a></w>"
    while next_xml_block a; do echo "$xml_block"; done' _ "$script"
  assert_success
  assert_output "1
2
3"
}

# bats test_tags=offline
@test "write_list_file writes one entry per line with \\n line breaks" {
  printf 'http://a\nhttp://b' >lf.txt
  printf 'http://a\r\n\r\n  http://b  \r\n' >crlf.txt
  printf 'http://a\rhttp://b\r' >cr.txt
  printf 'panlnk\r\nhttp://a\r\nhttp://b\r\n' >header.txt
  printf 'http://a\nhttp://b\n' >plain.expected
  printf 'panlnk\nhttp://a\nhttp://b\n' >panlnk.expected
  run env TMPDIR="$BATS_TEST_TMPDIR" bash -c 'source "$1"; script_name=test
    for name in lf crlf cr; do
      write_list_file "$name.txt"
      cmp "$list_path" plain.expected
      write_list_file "$name.txt" panlnk
      cmp "$list_path" panlnk.expected
      echo "$name $line_count"
    done
    write_list_file header.txt panlnk
    cmp "$list_path" panlnk.expected
    echo "header $line_count"' _ "$script"
  assert_success
  assert_output "lf 2
crlf 2
cr 2
header 2"
}

# bats test_tags=offline
@test "form_file keeps a path that starts with a dash from reading stdin" {
  run bash -c 'source "$1"; form_file -; echo; form_file "-a\"b"; echo' _ "$script"
  assert_success
  assert_output 'file=@"./-"
file=@"./-a\"b"'
}

# Run submit_and_wait with the API replaced by answers given as arguments, one
# per request: HTTP status and XML, separated by a space. Sleeps take no time.
run_submit_and_wait() {
  printf 'MZ' >sample.exe
  run bash -c 'source "$1"; shift
    script_name=test
    colour_init
    answers=("$@") calls=0
    sleep() { :; }
    api_request() {
      http_code="${answers[calls]%% *}" api_response="${answers[calls]#* }"
      calls=$((calls + 1))
    }
    submit_and_wait sample.exe 3600
    echo "verdict $verdict_code after $calls requests"' _ "$script" "$@"
}

# bats test_tags=offline
@test "submit_and_wait tries again after failed checks" {
  run_submit_and_wait \
    '200 <verdict>-102</verdict>' \
    '200 <upload-file-info><sha256>x</sha256></upload-file-info>' \
    '503 busy' \
    '000 ' \
    '200 <verdict>-100</verdict>' \
    '500 error' \
    '200 <verdict>1</verdict>'
  assert_success
  assert_output --partial "Checking the verdict failed (HTTP 503). Trying again at the next check."
  assert_output --partial "Checking the verdict failed (HTTP 000)."
  assert_output --partial "verdict 1 after 7 requests"
}

# bats test_tags=offline
@test "submit_and_wait gives up after three failed checks in a row" {
  run_submit_and_wait \
    '200 <verdict>-102</verdict>' \
    '200 <upload-file-info><sha256>x</sha256></upload-file-info>' \
    '503 busy' \
    '503 busy' \
    '503 busy'
  assert_failure 1
  assert_output --partial "Error 503: Unexpected HTTP status code."
}

# ----------------------------------------------------------------------------
# Slow tests: they wait for WildFire to analyse new samples

# Print the SHA256 of a file, using the script's own hash_file
sha256_of() {
  bash -c 'source "$1"; hash_file "$2"; echo "$file_sha256"' _ "$script" "$1"
}

# Download the maec report for a hash until it contains the text, for up to
# 10 minutes. Reports can come a few minutes after the verdict.
wait_for_maec_text() {
  local hash="$1" text="$2" i
  for ((i = 0; i < 10; i++)); do
    if wildfire.sh get-report "$hash" maec >/dev/null 2>&1 && grep -q "$text" "$hash.maec"; then
      return 0
    fi
    sleep 60
  done
  return 1
}

# bats test_tags=slow
@test "slow: real verdicts after a wait, packet captures, and password decryption" {
  require_slow
  if ! command -v zip >/dev/null 2>&1; then
    skip "needs zip"
  fi

  local good_password="wf-$RANDOM$RANDOM" bad_password="wf-$RANDOM$RANDOM"
  wildfire.sh get-test-file pe plain.exe
  wildfire.sh get-test-file pe good.exe
  wildfire.sh get-test-file pe bad.exe
  zip -q -P "$good_password" good.zip good.exe
  zip -q -P "$bad_password" bad.zip bad.exe

  # Three submissions wait in parallel
  local plain_pid good_pid bad_pid plain_status=0 good_status=0 bad_status=0
  wildfire.sh -v -nc get-verdict --submit-and-wait plain.exe >plain.out 2>&1 &
  plain_pid=$!
  wildfire.sh -v -nc get-verdict --submit-and-wait --password "$good_password" good.zip >good.out 2>&1 &
  good_pid=$!
  wildfire.sh -v -nc get-verdict --submit-and-wait --password "wrong-$bad_password" bad.zip >bad.out 2>&1 &
  bad_pid=$!
  wait "$plain_pid" || plain_status=$?
  wait "$good_pid" || good_status=$?
  wait "$bad_pid" || bad_status=$?
  cat plain.out good.out bad.out

  # The WildFire test PE is malware
  assert_equal "$plain_status" 3
  grep -q "Malware" plain.out

  # A packet capture without and with a platform
  local plain_sha
  plain_sha="$(sha256_of plain.exe)"
  run wildfire.sh get-pcap "$plain_sha"
  assert_success
  assert_saved_file pcap

  wildfire.sh get-report "$plain_sha" xml
  local xml platform=''
  xml="$(cat "$plain_sha.xml")"
  while [[ $xml =~ \<platform\>([0-9]+)\</platform\> ]]; do
    xml="${xml#*</platform>}"
    # Platforms from 100 up are static analyzers, except bare metal 501
    if ((BASH_REMATCH[1] < 100 || BASH_REMATCH[1] == 501)); then
      platform="${BASH_REMATCH[1]}"
      break
    fi
  done
  [[ -n $platform ]]
  mkdir platform
  cd platform
  run wildfire.sh get-pcap "$plain_sha" "$platform"
  assert_success
  assert_saved_file "$platform.pcap"
  cd ..

  # The right password decrypts the zip, so WildFire finds the malware in it
  local good_sha
  good_sha="$(sha256_of good.zip)"
  assert_equal "$good_status" 3
  wait_for_maec_text "$good_sha" "password decrypted"

  # A wrong password leaves nothing to analyse, which WildFire calls benign
  local bad_sha
  bad_sha="$(sha256_of bad.zip)"
  assert_equal "$bad_status" 0
  wait_for_maec_text "$bad_sha" "password failed to decrypt"
}
