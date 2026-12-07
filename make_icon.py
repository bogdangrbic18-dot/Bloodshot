"""Writes bloodshot.ico (all Windows sizes) and bloodshot.png - used for the .exe and the Desktop shortcut."""
import runpy

runpy.run_module("app_icon", run_name="__main__")
