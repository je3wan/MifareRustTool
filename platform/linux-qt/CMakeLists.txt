cmake_minimum_required(VERSION 3.21)
project(yamt-gui LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)

option(YAMT_SIMULATOR "Link against a simulator-enabled core (testing/QA only)" OFF)

find_package(Qt6 6.4 REQUIRED COMPONENTS Widgets)
find_program(CARGO_EXECUTABLE cargo REQUIRED HINTS "$ENV{HOME}/.cargo/bin")

get_filename_component(YAMT_REPO "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

file(GLOB_RECURSE YAMT_CORE_SOURCES CONFIGURE_DEPENDS "${YAMT_REPO}/src/*.rs")

set(CARGO_BASE_ARGS build --release --manifest-path "${YAMT_REPO}/Cargo.toml")
if(YAMT_SIMULATOR)
    # Keep simulator-enabled QA builds out of the release target directory.
    get_filename_component(YAMT_CARGO_TARGET "${CMAKE_BINARY_DIR}/cargo-sim" ABSOLUTE)
    list(APPEND CARGO_BASE_ARGS --features simulator --target-dir "${YAMT_CARGO_TARGET}")
    set(YAMT_CORE_LIB "${YAMT_CARGO_TARGET}/release/libyamt.so")
else()
    set(YAMT_CORE_LIB "${YAMT_REPO}/target/release/libyamt.so")
endif()

add_custom_command(
    OUTPUT "${YAMT_CORE_LIB}"
    COMMAND "${CARGO_EXECUTABLE}" ${CARGO_BASE_ARGS}
    WORKING_DIRECTORY "${YAMT_REPO}"
    DEPENDS ${YAMT_CORE_SOURCES} "${YAMT_REPO}/Cargo.toml"
    COMMENT "Building the MifareLinuxTool Rust core library (libyamt.so)"
    VERBATIM
)
add_custom_target(yamt_core_build ALL DEPENDS "${YAMT_CORE_LIB}")

get_filename_component(YAMT_CORE_DIR "${YAMT_CORE_LIB}" DIRECTORY)

add_executable(yamt-gui
    src/main.cpp
    src/MainWindow.cpp
    src/YamtClient.cpp
    src/MainWindow.h
    src/YamtClient.h
    resources.qrc
)
target_include_directories(yamt-gui PRIVATE
    "${YAMT_REPO}/include"
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)
target_link_directories(yamt-gui PRIVATE "${YAMT_CORE_DIR}")
target_link_libraries(yamt-gui PRIVATE Qt6::Widgets yamt)
add_dependencies(yamt-gui yamt_core_build)
target_compile_definitions(yamt-gui PRIVATE QT_NO_KEYWORDS_DISABLED)
set_target_properties(yamt-gui PROPERTIES
    OUTPUT_NAME "mifarelinuxtool-gui"
    BUILD_RPATH "${YAMT_CORE_DIR}"
    INSTALL_RPATH "$ORIGIN"
)

include(GNUInstallDirs)
install(TARGETS yamt-gui RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(PROGRAMS "${YAMT_REPO}/target/release/mifarelinuxtool"
        DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES "${YAMT_CORE_LIB}"
        DESTINATION "${CMAKE_INSTALL_BINDIR}")
install(FILES "${YAMT_REPO}/assets/mifarelinuxtool.desktop"
        DESTINATION "${CMAKE_INSTALL_DATADIR}/applications")
foreach(ICON_SIZE 16 22 24 32 48 64 96 128 256 512 1024)
    install(FILES
            "${YAMT_REPO}/assets/icons/hicolor/${ICON_SIZE}x${ICON_SIZE}/apps/mifarelinuxtool.png"
            DESTINATION "${CMAKE_INSTALL_DATADIR}/icons/hicolor/${ICON_SIZE}x${ICON_SIZE}/apps")
endforeach()
install(FILES "${YAMT_REPO}/assets/99-mifarelinuxtool.rules"
        DESTINATION lib/udev/rules.d)
