#!/bin/bash
# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License").
# You may not use this file except in compliance with the License.
# A copy of the License is located at
#
#  http://aws.amazon.com/apache2.0
#
# or in the "license" file accompanying this file. This file is distributed
# on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
# express or implied. See the License for the specific language governing
# permissions and limitations under the License.
#

set -e

S2N_FILES=$(find "$PWD" -type f -name "s2n_*.[ch]")
S2N_FILES+=" "
S2N_FILES+=$(find "$PWD"/codebuild/ -type f -name "*.sh")
S2N_FILES+=" "
S2N_FILES+=$(find "$PWD"/codebuild/ -type f -name "*.yml")
S2N_FILES+=" "
S2N_FILES+=$(find "$PWD"/tests/ -type f -name "*.sh")
S2N_FILES+=" "
S2N_FILES+=$(find "$PWD"/tests/integrationv2 -type f -name "*.py")
S2N_FILES+=" "
S2N_FILES+=$(find "$PWD" -type f -name "*.rs" | grep -v target)

# Read each header once. Report failures in the original order, including
# files with no lines, which never trigger a record in awk.
if ! awk '
    FNR <= 4 && tolower($0) ~ /copyright/ && tolower($0) ~ /amazon.com, inc. or its affiliates/ {
        copyright[FILENAME] = 1
    }
    /Apache License, Version 2.0|Apache-2.0/ { license[FILENAME] = 1 }
    FNR == 5 { nextfile }
    END {
        for (i = 1; i < ARGC; i++) {
            if (!copyright[ARGV[i]]) {
                print "Copyright Check Failed: " ARGV[i]
                failed = 1
            }
        }
        for (i = 1; i < ARGC; i++) {
            if (!license[ARGV[i]]) {
                print "License Check Failed: " ARGV[i]
                failed = 1
            }
        }
        if (failed) exit 1
    }
' $S2N_FILES; then
    printf "\\033[31;1mFAILED Copyright Check\\033[0m\\n"
    exit -1
else
    printf "\\033[32;1mPASSED Copyright Check\\033[0m\\n"
fi
