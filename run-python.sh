#!/bin/bash
if [ "$#" -ne 2 ]; then
    echo "Usage: $0 <output_directory> <input_file>"
    exit 1
fi

# Assign arguments to variables
output_directory="$1"
input_file="$2"

# Run Python implementation
output=$(python ./python/onion_builder.py "$output_directory" "$input_file")
echo "$output"
