#!/usr/bin/env fish

set -l script_dir (dirname (status filename))
cd "$script_dir"
or exit 1
go run ./cmd/launch
