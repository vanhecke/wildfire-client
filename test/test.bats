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
  run wildfire.sh --raw submit-file /path/to/testfile.pdf
  assert_success
  assert_output --partial "<upload-file-info>"
}

@test "submit-file with parsed output" {
  run wildfire.sh -nc submit-file /path/to/testfile.pdf
  assert_success
  assert_output --partial "Upload Status"
}