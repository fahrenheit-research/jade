cmake_minimum_required(VERSION 3.16)
project(atlas_meter C)
add_executable(meter src/main.c src/secure_boot.c src/telemetry_tls.c)
