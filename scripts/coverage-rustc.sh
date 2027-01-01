#!/bin/sh
# Only the workspace builds pass through here, including the program the tests start.
exec "$@" -Cinstrument-coverage -Clink-dead-code
