"""Compatibility shim: canonical implementation moved to eval/compare_testssl.py."""

from eval.compare_testssl import compare, load_ours, load_testssl, main

__all__ = ["compare", "load_ours", "load_testssl", "main"]
