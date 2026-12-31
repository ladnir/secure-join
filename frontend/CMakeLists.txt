set(SRCS
    main.cpp
    benchmark.cpp
    logstar.cpp
    rootmerge.cpp
    pimedian.cpp
    shuffledquicksort.cpp
    comparison_counts.cpp
    merge_benchmark.cpp
)

add_executable(secJoinfrontend ${SRCS})
target_link_libraries(secJoinfrontend secureJoin_Tests tests_cryptoTools)
