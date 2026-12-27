# CI builds this runner once so the compiler exits before the specs launch
# their own Crystal subprocesses. Locally, use `crystal spec scripts/spec`.
require "./spec/**"
