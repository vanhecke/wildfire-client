bats_require_minimum_version 1.5.0

setup_file() {
  # Take credentials from the repo's .env file unless the environment has some
  local env_file="$BATS_TEST_DIRNAME/../.env"
  if [[ -z ${WF_API_KEY-}${WF_CLIENT_ID-}${WF_ACCESS_TOKEN-} && -f $env_file ]]; then
    set -a
    source "$env_file"
    set +a
  fi

  # With a service account, the tests share one access token instead of each
  # fetching their own. Without one, they use WF_API_KEY.
  if [[ -z ${WF_ACCESS_TOKEN-} && -n ${WF_CLIENT_ID-} && -n ${WF_CLIENT_SECRET-} ]]; then
    WF_ACCESS_TOKEN="$("$BATS_TEST_DIRNAME/../wildfire.sh" get-token)"
    export WF_ACCESS_TOKEN
  fi
}

setup() {
  load 'test_helper/bats-support/load'
  load 'test_helper/bats-assert/load'
  load 'test_helper/bats-file/load'

  PATH="$BATS_TEST_DIRNAME/..:$PATH"

  # Downloads land in a directory that bats removes after each test
  cd "$BATS_TEST_TMPDIR"
}

require_service_account() {
  if [[ -z ${WF_CLIENT_ID-} || -z ${WF_CLIENT_SECRET-} ]]; then
    skip "needs WF_CLIENT_ID and WF_CLIENT_SECRET"
  fi
}

@test "can run our script" {
  run wildfire.sh --help
  assert_output --partial "A cli client for the Palo Alto Networks WildFire API"
}

@test "can run our script with a bad argument" {
  run wildfire.sh --bad-argument
  assert_failure
  assert_output --partial "Invalid parameter was provided"
}

@test "no command prints usage and fails" {
  run wildfire.sh
  assert_failure 1
  assert_output --partial "Usage:"
}

@test "get-verdict with raw output using sha256" {
  run wildfire.sh --raw get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_failure 3
  assert_output --partial "<get-verdict-info>"
}

@test "get-verdict with raw output using md5" {
  run wildfire.sh --raw get-verdict 0e4e3c2d84a9bc726a50b3c91346fbb1
  assert_failure 3
  assert_output --partial "<get-verdict-info>"
}

@test "get-verdict with parsed output using md5" {
  run wildfire.sh -nc get-verdict 0e4e3c2d84a9bc726a50b3c91346fbb1
  assert_failure 3
  assert_output --partial "Malware"
}

@test "get-verdict with parsed output using sha256" {
  run wildfire.sh -nc get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_failure 3
  assert_output --partial "Malware"
}

@test "get-verdict with unknown hash" {
  run wildfire.sh -nc get-verdict 0000000000000000000000000000000000000000000000000000000000000000
  assert_failure 4
  assert_output --partial "Unknown (-102)"
}

@test "get-verdict with invalid hash" {
  run wildfire.sh get-verdict invalidhash
  assert_failure 1
  assert_output --partial "Error 421: Invalid Argument"
}

@test "submit-url with raw output" {
  run wildfire.sh --raw submit-url http://www.pdf995.com/samples/pdf.pdf
  assert_success
  assert_output --partial "<upload-file-info>"
}

@test "submit-url with parsed output" {
  run wildfire.sh -nc submit-url http://www.pdf995.com/samples/pdf.pdf
  assert_success
  assert_output --partial "Adobe PDF document"
}

@test "get-sample with valid hash" {
  run wildfire.sh get-sample 19c20b84bd28cc534ea649747488dff45cb53539aaedc936ee2854f93cd6e368
  assert_success
  assert_file_exist "19c20b84bd28cc534ea649747488dff45cb53539aaedc936ee2854f93cd6e368.exe.000"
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

@test "get-test-file with invalid file type" {
  run wildfire.sh get-test-file invalidtype
  assert_failure
  assert_output --partial "Invalid file type provided"
}

@test "get-report with xml format" {
  run wildfire.sh get-report afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc xml
  assert_success
  assert_file_exist "afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc.xml"
}

@test "get-report with pdf format" {
  run wildfire.sh get-report afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc pdf
  assert_success
  assert_file_exist "afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc.pdf"
}

@test "get-report with maec format" {
  run wildfire.sh get-report ac1f40162a2435537171dbe29feaf3b75ce0d12c86db411259914ad75e689266 maec
  assert_success
  assert_file_exist "ac1f40162a2435537171dbe29feaf3b75ce0d12c86db411259914ad75e689266.maec"
}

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

@test "submit-file with missing file" {
  run wildfire.sh submit-file missing.exe
  assert_failure 1
  assert_output --partial "File not found: missing.exe"
}

@test "get-token prints only an access token on stdout" {
  require_service_account
  run --separate-stderr env -u WF_ACCESS_TOKEN wildfire.sh -v get-token
  assert_success
  assert_output --regexp '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$'
  [[ $stderr == *"Got an access token valid for"* ]]
}

@test "get-verdict with the service account" {
  require_service_account
  run env -u WF_ACCESS_TOKEN wildfire.sh -nc get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_failure 3
  assert_output --partial "Malware"
}

@test "get-verdict with an API key" {
  if [[ -z ${WF_API_KEY-} ]]; then
    skip "needs WF_API_KEY"
  fi
  run env -u WF_ACCESS_TOKEN -u WF_CLIENT_ID -u WF_CLIENT_SECRET wildfire.sh -nc get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_failure 3
  assert_output --partial "Malware"
}

@test "-k takes precedence over an access token" {
  run env WF_ACCESS_TOKEN=invalid wildfire.sh -k invalid get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_failure 1
  assert_output --partial "Error 401: Invalid API key"
}

@test "an invalid WF_ACCESS_TOKEN without a service account fails" {
  run env -u WF_CLIENT_ID -u WF_CLIENT_SECRET WF_ACCESS_TOKEN=invalid wildfire.sh get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_failure 1
  assert_output --partial "Error 401: The API rejected WF_ACCESS_TOKEN"
}

@test "an invalid WF_ACCESS_TOKEN is replaced from the service account" {
  require_service_account
  run env WF_ACCESS_TOKEN=invalid wildfire.sh -v -nc get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_failure 3
  assert_output --partial "Retrying with a new one"
  assert_output --partial "Malware"
}

@test "no credentials fails with a hint" {
  run env -u WF_API_KEY -u WF_ACCESS_TOKEN -u WF_CLIENT_ID -u WF_CLIENT_SECRET wildfire.sh get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_failure 1
  assert_output --partial "No credentials set"
}

@test "a client ID without a secret fails" {
  run env -u WF_API_KEY -u WF_ACCESS_TOKEN -u WF_CLIENT_SECRET WF_CLIENT_ID=someone wildfire.sh get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_failure 1
  assert_output --partial "Set both WF_CLIENT_ID and WF_CLIENT_SECRET"
}
