#!/bin/bash
if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <output_directory> <input_file>"
    exit 1
fi

# Assign arguments to variables
output_directory="$1"
input_file="$2"

# Run Rust implementation
output=$(cargo run --manifest-path ./rust/Cargo.toml "$output_directory" "$input_file")
echo "$output"
