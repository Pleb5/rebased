
if [ $# -eq 0 ]; then
    echo "Error: No argument provided"
    echo "Usage: $0 <command>"
    echo "Available commands:"
    echo "  build              - Just run build"
    echo "  build-install      - Build and install in ~/.local/bin"
    echo "  test-map           - Display test suites"
    echo "  test [filter...]   - Run tests, tags: suite:fileNo:testNo"
    echo "  package            - Cross-compile and package"
    echo "  count              - Count lines of code"
    echo "  clean              - Clean build artifacts"
    exit 1
fi


case "$1" in

    build)
    	zig build install -Doptimize=ReleaseSafe
	;;
    
    build-install)
	pidfile="$HOME/.based/agent.pid"
	if [ -s "$pidfile" ]; then
	    pid=$(cat "$pidfile")
	    kill "$pid" 2>/dev/null || true
	    rm -f "$pidfile"
	fi
	zig build install -Doptimize=ReleaseSafe
	du -h zig-out/bin/git-based 
	cp zig-out/bin/git-based ~/.local/bin/
	;;

    test-map)
	echo "Test Prefix Map"
	echo "  ut    Utilities"
	echo "  cr    Crypography"
	echo "  ks    Key Store"
	echo "  ag    Agent"
	echo "  cli   CLI"
	;;

    test)
	shift
	filters=()
	while [[ $# -gt 0 ]]; do
	    case $1 in
		--)
		    shift
		    break
		    ;;
		*)
		    filters+=("$1")
		    shift
		    ;;
	    esac
	done
	cmd=(zig build test --summary all)
	for f in "${filters[@]}"; do
	    cmd+=(-Dtest-filter="$f")
	done
	# Pass remaining arguments (if any) after --
	"${cmd[@]}" "$@"
	;;

    package)
	zig build package -Doptimize=ReleaseSafe
	zig build package -Doptimize=ReleaseSafe -Dtarget=aarch64-macos
	;;

    count)
	src_loc=$(find src -type f -name "*.zig" -print0 2>/dev/null \
		      | xargs -0 cat 2>/dev/null \
		      | grep -v -E '^\s*$|^\s*//' \
		      | wc -l)
	echo "$src_loc src"

	tests_loc=$(find tests -type f -name "*.zig" -print0 2>/dev/null \
			| xargs -0 cat 2>/dev/null \
			| grep -v -E '^\s*$|^\s*//' \
			| wc -l)
	echo "$tests_loc tests"
	
	build_loc=0
	if [ -f build.zig ]; then
            build_loc=$(grep -v -E '^\s*$|^\s*//' build.zig 2>/dev/null \
			    | wc -l)
	fi
	echo "$build_loc build"
	
	total_loc=$((src_loc + tests_loc + build_loc))
	echo "$total_loc total"
	;;

    clean)
	rm -rf zig-out/*
esac
echo "Done"
