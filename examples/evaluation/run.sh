#!/usr/bin/env bash
# Run only a locally built jagent evaluator and an existing Qwen3 checkpoint.
# Model responses go to the evaluator as data. The result directory holds CSVs.
set -euo pipefail

usage() {
    echo "Usage: bash run.sh EVALUATOR CHECKPOINT NEW_RESULTS_DIRECTORY [--tools] [--tasks]" >&2
    exit 2
}
if [[ $# -lt 3 || ! -f $1 || ! -x $1 || ! -d $2 ]]; then usage; fi
evaluator=("$1")
checkpoint=$2
output=$3
shift 3
if [[ ${1:-} == --tools ]]; then evaluator+=(--tools); shift; fi
tasks_only=false
if [[ ${1:-} == --tasks ]]; then tasks_only=true; shift; fi
if [[ $# != 0 ]]; then usage; fi
adapter=$(dirname "$0")/local_qwen.py
python=${PYTHON:-python3}
mkdir -- "$output"
scratch=$(mktemp -d)
cleanup_evaluation() {
    rm -f -- "$scratch"/{main,checks,replies,requests,episodes}
    rmdir -- "$scratch"
}
trap cleanup_evaluation EXIT

# Load the checkpoint once. Exchange one line in each direction so neither
# side depends on the capacity of an OS pipe. Model replies are data only.
if [[ $tasks_only == false ]]; then
    "${evaluator[@]}" generate >"$scratch/main"
    "${evaluator[@]}" generate checks >"$scratch/checks"
fi
exchange_fixtures() {
    if [[ $tasks_only == true ]]; then
        "${evaluator[@]}" tasks
        return
    fi
    local suite prompt reply
    for suite in main checks; do
        while IFS= read -r prompt <&3; do
            printf '%s\n' "$prompt" || return 1
            IFS= read -r reply || return 1
            printf '%s\n' "$reply" >&4 || return 1
        done 3<"$scratch/$suite"
    done 4>"$scratch/replies"
    # Rust drives the remaining exchange, advancing only after a correct step.
    "${evaluator[@]}" play
}

mkfifo "$scratch/requests"
# Both ends intentionally use the same FIFO. No regular file is overwritten.
# shellcheck disable=SC2094
if ! "$python" "$adapter" "$checkpoint" <"$scratch/requests" |
    exchange_fixtures >"$scratch/requests" 2>"$scratch/episodes"
then
    cat "$scratch/episodes" >&2
    exit 1
fi
if [[ $tasks_only == true ]]; then
    mv -- "$scratch/episodes" "$output/tasks.csv"
    suites=(tasks)
else
    count=$(wc -l <"$scratch/main")
    head -n "$count" "$scratch/replies" | "${evaluator[@]}" csv >"$output/main.csv"
    tail -n "+$((count + 1))" "$scratch/replies" | "${evaluator[@]}" csv checks >"$output/checks.csv"
    mv -- "$scratch/episodes" "$output/episodes.csv"
    suites=(main checks episodes)
fi
for suite in "${suites[@]}"; do
    awk -F, -v suite="$suite" 'NR > 1 { passed += $5 } END { print suite, passed "/" NR-1 }' "$output/$suite.csv"
done
