# Build Configuration for CI Test: linux-clang-test-sanitizers-601--unstable

## Overview
This document provides the complete build configuration for the GitHub Actions CI test named `linux-clang-test-sanitizers-601--unstable`.

## Workflow Configuration

### Source File
- **File**: `.github/workflows/test.yml`
- **Job**: `build-linux`
- **Workflow Name**: "Build and Test"

### Matrix Configuration (Line 110)
```yaml
- { compiler: clang, testsuite: test, sanitizers: sanitizers, test_range: "601-", unstable: unstable }
```

### Environment Variables
The following environment variables are set for this specific test configuration:

| Variable | Value | Description |
|----------|-------|-------------|
| `ARCH` | (default: x86_64) | Target architecture |
| `CC` | clang | C compiler to use |
| `DPDK` | (not set) | DPDK configuration |
| `LIBS` | (not set) | Additional libraries |
| `OPTS` | (not set) | Additional configure options |
| `TESTSUITE` | test | Test suite to run |
| `TEST_RANGE` | 601- | Test range (tests 601 and onwards) |
| `SANITIZERS` | sanitizers | Enable sanitizers |
| `UNSTABLE` | unstable | Mark as unstable (allows unstable tests) |

## Build Process

### 1. Runner Configuration
- **OS**: Ubuntu 24.04
- **Container**: ovn-org/ovn-tests (built from utilities/containers)
- **Privileged Mode**: Yes (required for network testing)

### 2. Container Setup (via .ci/ci.sh)
The build runs inside a container with the following settings:
- Privileged container with unlimited PIDs
- AppArmor disabled
- Source code mounted at `/workspace`
- Build directory at `/workspace/ovn-tmp`
- Kernel modules mounted read-only: `/lib/modules/$(uname -r)`

### 3. Compiler Configuration (via .ci/linux-build.sh)

#### Clang-Specific Configuration
When `CC=clang` with `SANITIZERS=sanitizers`, the following is applied:

**Common Compiler Flags** (for OVS):
```bash
COMMON_CFLAGS="-O1 -fno-omit-frame-pointer -fno-common -g -Wno-error=unused-command-line-argument"
```

**OVN-Specific Flags**:
```bash
OVN_CFLAGS="-fsanitize=address,undefined"
```

**Configure Options**:
```bash
OPTS="--enable-Werror"
```

### 4. Build Steps

#### OVS (Open vSwitch) Build
```bash
cd ovs
./boot.sh
./configure CFLAGS="${COMMON_CFLAGS}"
make -j4
```

#### OVN Build
```bash
./boot.sh
./configure CFLAGS="${COMMON_CFLAGS} ${OVN_CFLAGS}" --enable-Werror
make -j4
```

### 5. Test Execution

#### Stable Tests (Tests 601+, excluding unstable)
```bash
make check -j4 \
  TESTSUITEFLAGS="-j4 601-" \
  RECHECK=no \
  SKIP_UNSTABLE=yes
```

#### Unstable Tests (Only unstable tests)
Since `UNSTABLE=unstable`, the following additional test run is performed:
```bash
make check -j4 \
  TESTSUITEFLAGS="-j4 -k unstable" \
  RECHECK=yes \
  SKIP_UNSTABLE=no
```

### 6. Sanitizers Configuration

The test uses **AddressSanitizer** and **UndefinedBehaviorSanitizer**:

- **AddressSanitizer (ASan)**: Detects memory errors like buffer overflows, use-after-free, memory leaks
- **UndefinedBehaviorSanitizer (UBSan)**: Detects undefined behavior like integer overflow, null pointer dereference

**Special Configuration for ARM64** (if applicable):
```bash
ASAN_OPTIONS="detect_leaks=0"  # Only if clang version < 16.0.0 on aarch64
```

### 7. Timeout Configuration
- **Overall Timeout**: 2 hours (specified in workflow)
- **Test Timeout**: Can be configured via `TIMEOUT` environment variable (default: 0 = no timeout)

## Complete Command Flow

Here's the complete sequence of commands executed for this test:

```bash
# 1. Container is started with ovn-org/ovn-tests image
podman run --privileged -d \
  --pids-limit=-1 \
  --security-opt apparmor=unconfined \
  -v /lib/modules/$(uname -r):/lib/modules/$(uname -r):ro \
  -v $OVN_PATH:/workspace/ovn:Z \
  -v $OVS_PATH:/workspace/ovs:Z \
  ovn-org/ovn-tests

# 2. Source copied to working directory
mkdir -p /workspace/ovn-tmp
cp -a /workspace/ovn/. /workspace/ovn-tmp
rm -rf /workspace/ovn-tmp/ovs
cp -a /workspace/ovs/. /workspace/ovn-tmp/ovs

# 3. Build OVS with optimizations disabled for sanitizers
cd /workspace/ovn-tmp/ovs
./boot.sh
./configure CFLAGS="-O1 -fno-omit-frame-pointer -fno-common -g -Wno-error=unused-command-line-argument"
make -j4

# 4. Build OVN with sanitizers enabled
cd /workspace/ovn-tmp
./boot.sh
./configure CFLAGS="-O1 -fno-omit-frame-pointer -fno-common -g -Wno-error=unused-command-line-argument -fsanitize=address,undefined" --enable-Werror
make -j4

# 5. Run stable tests (601+, excluding unstable)
make check -j4 TESTSUITEFLAGS="-j4 601-" RECHECK=no SKIP_UNSTABLE=yes

# 6. Run unstable tests only
make check -j4 TESTSUITEFLAGS="-j4 -k unstable" RECHECK=yes SKIP_UNSTABLE=no

# 7. Archive logs if failure occurs
tar -czvf /workspace/logs.tgz /workspace/logs/
```

## Key Features of This Configuration

1. **Memory Safety Testing**: Uses AddressSanitizer and UndefinedBehaviorSanitizer to detect memory and undefined behavior issues
2. **Test Range**: Tests from test 601 onwards (larger test numbers, typically longer/more complex tests)
3. **Unstable Tests Included**: Specifically runs tests marked as "unstable" that may be flaky
4. **Debug Optimizations**: Uses `-O1` instead of `-O2` for better sanitizer error messages
5. **Frame Pointers Preserved**: `-fno-omit-frame-pointer` for better stack traces in error reports

## Log Collection

On failure or cancellation, logs are collected from:
- `config.log` - Configure output
- `tests/testsuite.log` - Test results
- `tests/testsuite.dir/*/testsuite.log` - Individual test logs

These are archived as `logs.tgz` and uploaded as GitHub Actions artifacts with the name:
`logs-linux-clang-test-sanitizers-601--unstable`

## Related Files

- `.github/workflows/test.yml` - Main workflow definition
- `.ci/ci.sh` - Container orchestration script
- `.ci/linux-build.sh` - Build and test execution script
- `.ci/linux-util.sh` - Utility functions for CI
- `utilities/containers/` - Container image definitions
