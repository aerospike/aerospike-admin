# Copyright 2026 Aerospike, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import unittest
from unittest.mock import DEFAULT, patch

from test.e2e import lib


class TestStart(unittest.TestCase):
    def test_a_failed_start_starts_the_servers_again_next_time(self):
        with patch.multiple(
            lib,
            RUNNING=False,
            SERVER_IP=None,
            CLIENT=None,
            NODES=[None] * lib.NODE_CAPACITY,
            USE_DOCKER_SERVERS=True,
            init_work_dir=DEFAULT,
            init_state_dirs=DEFAULT,
            remove_work_dir=DEFAULT,
            remove_state_dirs=DEFAULT,
            start_server=DEFAULT,
        ) as mocks:
            mocks["start_server"].side_effect = Exception("pull failed")

            with self.assertRaisesRegex(Exception, "^pull failed$"):
                lib.start()

            with self.assertRaisesRegex(Exception, "^pull failed$"):
                lib.start()


if __name__ == "__main__":
    unittest.main()
