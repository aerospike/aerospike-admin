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
from unittest.mock import DEFAULT, MagicMock, patch

import docker

from test.e2e import lib


class TestStart(unittest.TestCase):
    def _start_with_a_failing_last_node(self, nodes):
        def start_server(first_base, index, **kwargs):
            if index > len(nodes):
                raise Exception("pull failed")

            lib.NODES[index - 1] = nodes[index - 1]
            return "127.0.0.1"

        return patch.multiple(
            lib,
            RUNNING=False,
            SERVER_IP=None,
            CLIENT=None,
            NODES=[None] * lib.NODE_CAPACITY,
            NODE_CONFS=[None] * lib.NODE_CAPACITY,
            USE_DOCKER_SERVERS=True,
            init_work_dir=DEFAULT,
            init_state_dirs=DEFAULT,
            remove_work_dir=DEFAULT,
            remove_state_dirs=DEFAULT,
            dump_docker_logs=DEFAULT,
            start_server=MagicMock(side_effect=start_server),
        )

    def test_a_failed_start_stops_the_nodes_it_started(self):
        node = MagicMock()

        with self._start_with_a_failing_last_node([node]):
            with self.assertRaisesRegex(Exception, "^pull failed$"):
                lib.start(num_nodes=2)

            node.stop.assert_called_once_with()
            node.remove.assert_called_once_with()
            self.assertEqual(lib.NODES, [None] * lib.NODE_CAPACITY)
            self.assertFalse(lib.RUNNING)

    def test_a_failed_node_stop_keeps_the_start_error(self):
        node = MagicMock()
        node.stop.side_effect = docker.errors.NotFound("No such container")

        with self._start_with_a_failing_last_node([node]):
            with self.assertRaisesRegex(Exception, "^pull failed$"):
                lib.start(num_nodes=2)

    def test_a_failed_node_stop_still_cleans_up_the_rest(self):
        first, second = MagicMock(), MagicMock()
        first.stop.side_effect = docker.errors.NotFound("No such container")

        with self._start_with_a_failing_last_node([first, second]) as mocks:
            with self.assertRaises(Exception):
                lib.start(num_nodes=3)

            second.stop.assert_called_once_with()
            second.remove.assert_called_once_with()
            mocks["remove_state_dirs"].assert_called_once_with()
            mocks["remove_work_dir"].assert_called_once_with()
            self.assertEqual(lib.NODES, [None] * lib.NODE_CAPACITY)
            self.assertFalse(lib.RUNNING)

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
