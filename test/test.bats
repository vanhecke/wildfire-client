setup() {
  load 'test_helper/bats-support/load'
  load 'test_helper/bats-assert/load'
  # get the containing directory of this file
  DIR="$( cd "$( dirname "$BATS_TEST_FILENAME" )" >/dev/null 2>&1 && pwd )"
  # add the parent directory to the PATH
  PATH="$DIR/..:$PATH"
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

@test "get-verdict with raw output using sha256" {
  run wildfire.sh --raw get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_success
  assert_output --partial "<get-verdict-info>"
}

@test "get-verdict with raw output using md5" {
  run wildfire.sh --raw get-verdict 0e4e3c2d84a9bc726a50b3c91346fbb1
  assert_success
  assert_output --partial "<get-verdict-info>"
}

@test "get-verdict with parsed output using md5" {
  run wildfire.sh -nc get-verdict 0e4e3c2d84a9bc726a50b3c91346fbb1
  assert_output --partial "Malware"
}

@test "get-verdict with parsed output using sha256" {
  run wildfire.sh -nc get-verdict afe6b95ad95bc689c356f34ec8d9094c495e4af57c932ac413b65ef132063acc
  assert_output --partial "Malware"
}

@test "submit-file with raw output" {
  run wildfire.sh --raw submit-file test/samples/19c20b84bd28cc534ea649747488dff45cb53539aaedc936ee2854f93cd6e368_exe
  assert_success
  assert_output --partial "<upload-file-info>"
}

@test "submit-file with parsed output" {
  run wildfire.sh -nc submit-file test/samples/19c20b84bd28cc534ea649747488dff45cb53539aaedc936ee2854f93cd6e368_exe
  assert_success
  assert_output --partial "Upload Status"
}

@test "get-sample with valid hash" {
  run wildfire.sh get-sample 19c20b84bd28cc534ea649747488dff45cb53539aaedc936ee2854f93cd6e368
  assert_success
  assert_output --partial "Fetching sample for hash"
}

@test "get-sample with valid hash but no access to the sample" {
  run wildfire.sh get-sample a8c8535f49c3869518e9d62f95086e5ac36526ea61d4203aa8d2077d33ae9faa
  assert_success
  assert_output --partial "Received HTTP 403 Forbidden."
}

@test "get-sample with invalid hash" {
  run wildfire.sh get-sample invalidhash
  assert_failure
  assert_output --partial "Missing required argument to get_sample()"
}