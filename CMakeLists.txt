cmake_minimum_required(VERSION 3.20)
project(Hydrogen CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(research
	src/main.cpp
	tuntap/vpn.cpp
	ipparser/ipv4_parser.cpp
)

target_include_directories(research PRIVATE
	tuntap
	ipparser
	firewall
)
