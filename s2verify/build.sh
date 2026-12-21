#!/bin/sh
# Build the s2verify emulator (binary: ./s2v in the MAME checkout).
# Needs SDL2 (sdl2-config) and python3.  SDL2 was built from source into ~/s2c/.deps because
# Homebrew was not writable; point SDL_ROOT elsewhere if yours lives somewhere else.
set -e
cd "$(dirname "$0")/.."
SDL_ROOT="${SDL_ROOT:-$HOME/s2c/.deps}"
export PATH="$SDL_ROOT/bin:$PATH"
exec make SUBTARGET=s2v SOURCES=src/mame/s2verify/s2verify.cpp OSD=sdl USE_LIBSDL=1 \
	SDL_INSTALL_ROOT="$SDL_ROOT" NOWERROR=1 PYTHON_EXECUTABLE=python3 -j"$(sysctl -n hw.ncpu 2>/dev/null || nproc)" "$@"
