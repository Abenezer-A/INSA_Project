#!/bin/sh
# wait-for-it.sh: wait for a host and port to be available before executing a command
#
# Author: Gilles Quenot
#
# Example:
# ./wait-for-it.sh -h db -p 5432 -- echo "Database is up"

set -e

HOST="$1"
PORT="$2"
shift 2
CMD="$@"

# Check if host and port are provided
if [ -z "$HOST" ] || [ -z "$PORT" ]; then
  echo "Usage: $0 host port [command]"
  exit 1
fi

# Wait for the service to be available
echo "Waiting for $HOST:$PORT..."
while ! nc -z "$HOST" "$PORT"; do
  sleep 1
done
echo "$HOST:$PORT is available."

# Execute the command
exec $CMD