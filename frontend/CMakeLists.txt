
set( SRCS 
	main.cpp
	benchmark.cpp
	)

add_executable(secJoinfrontend  ${SRCS})

target_link_libraries(secJoinfrontend secureJoin_Tests tests_cryptoTools)

# Public circuit accounting; does not generate correlations or run timed merges.
add_executable(comparison_counts comparison_counts.cpp)
target_link_libraries(comparison_counts secureJoin)

add_executable(logstar logstar.cpp)
target_link_libraries(logstar secureJoin)

add_executable(rootmerge rootmerge.cpp)
target_link_libraries(rootmerge secureJoin)

add_executable(pimedian pimedian.cpp)
target_link_libraries(pimedian secureJoin)

add_executable(shuffledquicksort shuffledquicksort.cpp)
target_link_libraries(shuffledquicksort secureJoin)

# The paper benchmark uses coproto's Boost.Asio transport unconditionally.
if(UNIX AND SECUREJOIN_ENABLE_BOOST)
    add_executable(paper_benchmark paper_benchmark.cpp)
    target_link_libraries(paper_benchmark secureJoin)
endif()

# These targets rebuild the packed Logstar translation unit against the same
# static library as paper_benchmark, selecting its shuffle-first request order.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND SECUREJOIN_ENABLE_BOOST)
    function(add_pooled_benchmark name)
        add_executable(${name} EXCLUDE_FROM_ALL paper_benchmark.cpp
            ../secure-join/Sort/PackedLogStar.cpp)
        target_compile_definitions(${name} PRIVATE SECUREJOIN_PAPER_POOL)
        target_link_libraries(${name} secureJoin)
    endfunction()
    add_pooled_benchmark(paper_benchmark_pool)
    add_pooled_benchmark(paper_benchmark_pool_qpc)
    target_compile_definitions(paper_benchmark_pool_qpc PRIVATE SECUREJOIN_PAPER_QPC)
endif()
