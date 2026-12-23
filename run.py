#!/usr/bin/env python3
"""Entry point: python run.py config.json"""
import sys

from secagent.runner import main

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: python run.py config.json")
    sys.exit(main(sys.argv[1]))
