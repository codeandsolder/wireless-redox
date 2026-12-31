#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Verify a real, installed Wave7 native production APK, not a probe build.
set -euo pipefail

fail() { printf 'Wave7 production package: %s\n' "$*" >&2; exit 1; }

# Only read top-level info attributes, never payload names or script bodies.
apk_field() {
    awk -v key="$1:" '
        /^info:$/ { info=1; next }
        /^[^[:space:]]/ { info=0 }
        info && $1==key && /^  [^ ]/ {
            sub(/^  [^:]+: /, ""); print; n++
        }
        END { if (n != 1) exit 1 }
    ' "$2"
}

apk_list() {
    awk -v key="$1:" '
        /^info:$/ { info=1; next }
        /^[^[:space:]]/ { info=0; active=0 }
        info && /^  [^ ]/ { active=($1==key) }
        info && active && /^    - / {
            sub(/^    - /, ""); gsub(/\047/, ""); print
        }
    ' "$2"
}

# Read the resolved OpenWrt package inventory, not a second version formula.
inventory_field() {
    local value
    value=$(awk -v name="$1" -v key="$2:" '
        /^Package: / { active=($2==name) }
        active && $1==key { print $2; n++ }
        END { if(n!=1) exit 1 }
    ' "$3") || return 1
    # OpenWrt version_abbrev uses the full source hash in DUMP metadata
    # but eight hex digits in the actual package version.
    if [[ "$2" == Version ]]; then
        printf '%s\n' "$value" | sed -E 's/~([0-9a-f]{8})[0-9a-f]{32}(-r[0-9]+)$/~\1\2/'
    else
        printf '%s\n' "$value"
    fi
}

# The rootfs recipe reads existing *.install receipts. Missing receipts
# can therefore omit a selected package without an APK solver error.
# Derive the concrete selected names independently from Kconfig and the
# generated package inventory, including OpenWrt's ABI-version suffix.
selected_package_names() {
    awk '
        FNR == NR {
            if (/^CONFIG_PACKAGE_.*=y$/) {
                option=$0
                sub(/^CONFIG_PACKAGE_/, "", option)
                sub(/=y$/, "", option)
                selected[option]=1
            }
            next
        }
        function emit() {
            if (name in selected) {
                if (seen[name]++) exit 1
                suffix=""
                if (abi != "" && name !~ /^kmod-/)
                    suffix=(name ~ /[0-9]$/ ? "-" : "") abi
                print name suffix
            }
        }
        /^Package: / { emit(); name=$2; abi=""; next }
        /^ABI-Version: / { abi=$2 }
        /^@@$/ { emit(); name=""; abi="" }
        END { emit(); print "kernel" }
    ' "$1" "$2" | LC_ALL=C sort -u
}

check_selected_packages() (
    local config=$1 inventory=$2 apk=$3 root=$4 scratch=$5
    local expected="$scratch/selected-packages" installed="$scratch/installed-package-names"
    selected_package_names "$config" "$inventory" > "$expected" || return 1
    test -s "$expected" || return 1
    "$apk" --root "$root" --no-cache --network=no --logfile=no --repositories-file /dev/null \
        query --installed --fields name --format json '*' |
        jq -er '.[].name' | LC_ALL=C sort -u > "$installed" || return 1
    LC_ALL=C comm -23 "$expected" "$installed" > "$scratch/missing-packages" || return 1
    LC_ALL=C comm -13 "$expected" "$installed" > "$scratch/unselected-packages" || return 1
    if test -s "$scratch/missing-packages"; then
        fail "image lacks selected packages: $(tr '\n' ' ' < "$scratch/missing-packages")"
    fi
    if test -s "$scratch/unselected-packages"; then
        fail "image includes unselected packages: $(tr '\n' ' ' < "$scratch/unselected-packages")"
    fi
    printf 'Exact set of %s selected concrete image packages installed\n' "$(awk 'END { print NR }' "$expected")"
)

# Every installed kmod, including a package backed entirely by built-in
# kernel code, must depend on the exact installed kernel ABI. ELF closure
# alone cannot attest an empty provider package. Read the independently
# authenticated package identities and their actual generated APK index.
check_installed_kernel_abi() (
    local records=$1 metadata=$2 release=$3 abi=$4 expected
    [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$abi" =~ ^[0-9a-f]{32}$ ]] ||
        fail 'invalid linked kernel ABI'
    expected=$(awk -F '\t' '$1=="kernel" {print $2; n++} END {exit n!=1}' "$records") ||
        fail 'exactly one installed kernel APK required'
    local prefix="$release~$abi-r"
    [[ "$expected" == "$prefix"* && "${expected#"$prefix"}" =~ ^[0-9]+$ ]] ||
        fail "installed kernel APK $expected differs from linked kernel $release~$abi"
    jq -er --arg kernel "$expected" --rawfile records "$records" '
        .packages as $index |
        ($records | split("\n") | map(select(length>0) | split("\t"))) as $installed |
        [$installed[] |
            .[0] as $name | .[1] as $version |
            [$index[] | select(.name==$name and .version==$version)] as $matches |
            if ($matches|length)!=1 then "ambiguous package: "+$name
            elif ($name|startswith("kmod-")) then
                ($matches[0].depends // [] | map(select(test("^!?kernel([<>=~]|$)")))) as $deps |
                if $deps==["kernel="+$kernel] then empty
                else $name+": "+($deps|join(",")) end
            else empty end] |
        if length==0 then "All installed kmod APKs depend on exact kernel "+$kernel
        else error("wrong installed kmod kernel dependency: "+join("; ")) end
    ' "$metadata" || fail 'installed kmod APK ABI differs from linked kernel'
)

# Authenticate the actual image module bytes, not just its APK database
# and loader compatibility. The signed ADB payload describes each regular
# file with a SHA-256 digest; no extraction or trusting an installed list.
# All original kernel module tree files have exactly one package owner.
check_installed_kernel_payload() (
    local apk=$1 root=$2 repo=$3 scratch=$4 release=$5
    local expected="$scratch/kernel-payload.expected" name version
    [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'invalid module release'
    test -d "$root/lib" && test ! -L "$root/lib" || fail 'non-directory or linked module tree'
    : > "$expected"
    while IFS=$'\t' read -r name version _; do
        case "$name" in kernel|kmod-*) ;; *) continue ;; esac
        "$apk" adbdump --format json "$repo/$name-$version.apk" |
            jq -er --arg release "$release" --arg owner "$name" '
                [ .paths[] |
                    select((.name // "") == "lib/modules" or
                           ((.name // "") | startswith("lib/modules/"))) |
                    .name as $dir | (.files // [])[] |
                    if ($dir == ("lib/modules/"+$release) or
                        ($dir | startswith("lib/modules/"+$release+"/"))) and
                       ($dir | split("/") | all(test("^[a-zA-Z0-9_.+-]+$") and .!="." and .!="..")) and
                       (.name | test("^[a-zA-Z0-9_.+-]+$") and .!="." and .!="..") and
                       ((.hash // "") | test("^[0-9a-f]{64}$")) and
                       (.size | type=="number" and .>=0 and .==floor)
                    then [$dir+"/"+.name, .hash, (.size|tostring), $owner] | @tsv
                    else error("invalid module payload record in "+$owner) end
                ] | join("\n")
            ' | sed '/^$/d' >> "$expected" ||
            fail "unable to authenticate kernel payload of $name"
    done < "$scratch/installed-identities"
    test -s "$expected" || fail 'empty signed module payload inventory'
    LC_ALL=C sort -t $'\t' -k1,1 "$expected" -o "$expected"
    awk -F '\t' 'seen[$1]++ {print "duplicate module payload owner: "$1 > "/dev/stderr"; exit 1}' "$expected" ||
        fail 'ambiguous module payload ownership'
    check_kernel_payload_receipt "$root/lib/modules" "$expected" "$release"
)

# Reuse the complete authenticated module payload receipt, including the
# built-in tables, for a retained diagnostic module's original inventory.
# A closure report only describes ELF modules, not every loader input.
check_kernel_payload_receipt() (
    local module_root=$1 expected=$2 release=$3 actual paths path hash bytes name actual_hash
    [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'invalid module release'
    test -d "$module_root" && test ! -L "$module_root" || fail 'non-directory or linked module tree'
    test -d "$module_root/$release" && test ! -L "$module_root/$release" || fail 'missing linked release module tree'
    test -s "$expected" && test ! -L "$expected" || fail 'missing authenticated module payload receipt'
    # Validate the receipt grammar before resolving any relative path.
    awk -F '\t' -v prefix="lib/modules/$release/" '
        NF!=4 || index($1,prefix)!=1 || $2 !~ /^[0-9a-f]{64}$/ ||
        $3 !~ /^[0-9]+$/ || $4 !~ /^[a-zA-Z0-9_.+-]+$/ || seen[$1]++ { exit 1 }
        { n=split(substr($1,length(prefix)+1), parts, "/");
          for (i=1;i<=n;i++) if (parts[i] !~ /^[a-zA-Z0-9_.+-]+$/ || parts[i]=="." || parts[i]=="..") exit 1 }
    ' "$expected" || fail 'invalid authenticated module payload receipt'
    paths=$(find "$module_root" -mindepth 1 ! -type d ! -type f -print) || fail 'unable to enumerate module tree'
    test -z "$paths" || fail 'non-regular module tree object'
    actual=$(find "$module_root" -type f -printf 'lib/modules/%P\n' | LC_ALL=C sort) || fail 'unable to enumerate module payload'
    paths=$(cut -f1 "$expected" | LC_ALL=C sort) || fail 'unable to read module receipt'
    test "$paths" = "$actual" || fail 'installed module payload paths differ from authenticated APKs'
    while IFS=$'\t' read -r path hash bytes name || [[ -n $path ]]; do
        path="$module_root/${path#lib/modules/}"
        test -f "$path" && test ! -L "$path" &&
            test "$(stat -c %s "$path")" = "$bytes" ||
            fail "module payload size/type mismatch: $path ($name)"
        actual_hash=$(sha256sum "$path") || fail "unable to hash module payload: $path"
        test "${actual_hash%% *}" = "$hash" || fail "module payload digest mismatch: $path ($name)"
    done < "$expected"
    printf 'All %s kernel module payload files match signed APKs\n' "$(wc -l < "$expected")"
)

# The kernel's complete linked module closure is necessary, but it can
# accidentally succeed because an unrelated image package supplies an
# undeclared modular dependency. Bind every actual module to its signed
# APK owner and ask the original apk solver about each consumer alone.
module_package_graph() (
    local closure=$1 payload=$2
    jq -e --rawfile payload "$payload" '
        ($payload | split("\n") | map(select(length>0) | split("\t") |
            select(.[0] | endswith(".ko")) |
            {filename:(.[0]|split("/")|last), sha256:.[1], package:.[3]})) as $rows |
        .modules as $modules |
        if ($rows|length)!=($rows|map(.filename)|unique|length) or
           ($rows|length)!=($modules|length) or
           .module_count!=($modules|length)
        then error("signed module inventory and linked closure differ")
        else . end |
        INDEX($rows[]; .filename) as $files |
        if any($modules[]; $files[.filename].sha256!=.sha256 or
            ($files[.filename].package|type)!="string") or
           ($modules|map(.filename)|unique|length)!=($rows|length)
        then error("linked module lacks exact signed package owner")
        else . end |
        {
            owners: ($rows|map(.package)|unique),
            baseline: [],
            modules: [$modules | to_entries[] | .key as $name |
                $files[.value.filename] + {module:$name}] | sort_by(.package,.module),
            edges: ([$modules | to_entries[] | .key as $name | .value as $module |
                $module.depends[] as $dependency |
                if ($modules|has($dependency)|not) then
                    error("unresolved linked module dependency: "+$dependency)
                else
                    {module:$name, dependency:$dependency,
                     consumer:$files[$module.filename].package,
                     provider:$files[$modules[$dependency].filename].package}
                end] | sort_by(.consumer,.provider,.module,.dependency))
        }
    ' "$closure" || fail 'cannot bind linked modules to signed APK owners'
)

# Use the actual apk dependency solver (including version constraints,
# alternatives and virtual provides), not a parallel package grammar.
# The index must contain exactly the authenticated installed archives,
# not a second version or unrelated available provider.
solve_package_dependencies() (
    local apk=$1 index=$2 keys=$3 identities=$4 arch=$5 work=$6 graph=$7 report=$8
    local owner version name
    local -a baseline=()
    mkdir "$work/empty-root" || return 1
    local -a solver=("$apk" --allow-untrusted --network=no --logfile=no
        --keys-dir "$keys" --root "$work/empty-root" --arch "$arch"
        --repositories-file /dev/null --repository "file://$index")
    # Initialize an empty database. Never install or execute any provider
    # package; query --recursive solves a fresh world constraint in memory.
    "${solver[@]}" add --initdb --usermode --no-scripts > "$work/empty-root.log" || return 1
    jq -e --rawfile identities "$identities" '
        ($identities | split("\n") | map(select(length>0)|split("\t")) |
            map({key:.[0],value:.[1]}) | from_entries) as $versions |
        (.owners + .baseline) as $owners |
        all($owners[]; $versions[.]!=null) and
        all(.edges[]; (.consumer as $c | $owners|index($c)!=null) and
                      (.provider as $p | $owners|index($p)!=null))
    ' "$graph" >/dev/null || fail 'package graph owner absent from authenticated inventory'
    jq -r '.baseline[]' "$graph" > "$work/baseline" || return 1
    while IFS= read -r name; do
        version=$(awk -F '\t' -v owner="$name" '$1==owner {print $2; n++} END {exit n!=1}' "$identities") ||
            fail "ambiguous baseline package $name"
        baseline+=("$name=$version")
    done < "$work/baseline"
    jq -r '.owners | unique[]' "$graph" > "$work/consumers" || return 1
    : > "$work/solutions.jsonl"
    while IFS= read -r owner; do
        version=$(awk -F '\t' -v owner="$owner" '$1==owner {print $2; n++} END {exit n!=1}' "$identities") ||
            fail "ambiguous installed consumer $owner"
        "${solver[@]}" query --recursive --fields name,version --format json "${baseline[@]}" "$owner=$version" \
            > "$work/solution.json" || fail "cannot solve package owner $owner"
        jq -e --arg owner "$owner" --arg version "$version" --slurpfile graph "$graph" \
            --rawfile identities "$identities" '
            ($identities | split("\n") | map(select(length>0)|split("\t")) |
                map({key:.[0],value:.[1]}) | from_entries) as $versions |
            if type!="array" or any(.[]; $versions[.name]!=.version) or
               (map(.name)|unique|length)!=length or
               (any(.[]; .name==$owner and .version==$version)|not)
            then error("unexpected package selected by solver for "+$owner)
            else . end |
            (map(.name)) as $solved |
            ([$graph[0].edges[] | .consumer as $consumer |
                select($solved|index($consumer)!=null)]) as $active |
            ([$active[].provider] | unique) as $required |
            ([$active[] | .provider as $provider |
                select($solved|index($provider)==null) |
                .consumer+" -> "+.provider] | unique) as $missing |
            if ($missing|length)>0 then
                error("package dependency missing: "+($missing|join(", "))+
                    " (standalone solve of "+$owner+")")
            else {consumer:$owner, required_providers:$required, selected:(sort_by(.name))}
            end
        ' "$work/solution.json" >> "$work/solutions.jsonl" ||
            fail "package owner dependency closure rejected: $owner"
    done < "$work/consumers"
    jq --slurpfile solutions "$work/solutions.jsonl" \
        '. + {solutions:$solutions}' "$graph" > "$report" || return 1
)

check_package_dependencies() (
    local apk=$1 repo=$2 keys=$3 scratch=$4 arch=$5 work=$6 report=$7
    local name version
    local -a archives=()
    while IFS=$'\t' read -r name version _; do
        archives+=("$repo/$name-$version.apk")
    done < "$scratch/installed-identities"
    (( ${#archives[@]} > 0 )) || fail 'no authenticated APKs for dependency solver'
    sha256sum -c --quiet "$scratch/installed-archives.sha256" ||
        fail 'authenticated APK inputs changed before dependency solve'
    "$apk" --keys-dir "$keys" --network=no --logfile=no mkndx \
        --output "$work/packages.adb" "${archives[@]}" > "$work/index.log" || return 1
    solve_package_dependencies "$apk" "$work/packages.adb" "$keys" \
        "$scratch/installed-identities" "$arch" "$work" "$work/graph.json" "$report" || return 1
    sha256sum -c --quiet "$scratch/installed-archives.sha256" ||
        fail 'authenticated APK inputs changed during dependency solve'
    jq -r '"All "+(.edges|length|tostring)+" concrete dependency edges covered; "+
        (.solutions|length|tostring)+" independent APK owner solves"' "$report"
)

check_module_package_dependencies() (
    local apk=$1 repo=$2 keys=$3 scratch=$4 arch=$5 closure=$6 report=$7
    local work="$scratch/module-package-solve"
    mkdir "$work" || return 1
    module_package_graph "$closure" "$scratch/kernel-payload.expected" > "$work/graph.json" || return 1
    check_package_dependencies "$apk" "$repo" "$keys" "$scratch" "$arch" "$work" "$report"
)

check_userspace_package_dependencies() (
    local apk=$1 root=$2 repo=$3 keys=$4 scratch=$5 arch=$6 closure=$7 report=$8
    local work="$scratch/userspace-package-solve" scripts
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    mkdir "$work" || return 1
    sha256sum -c --quiet "$scratch/installed-archives.sha256" ||
        fail 'authenticated APK inputs changed before userspace graph construction'
    "$scripts/wave7-package-tool.sh" "$scratch" wave7-userspace-closure package-graph \
        "$root" "$closure" "$apk" "$repo" "$scratch/installed-identities" "$work/graph.json" || return 1
    check_package_dependencies "$apk" "$repo" "$keys" "$scratch" "$arch" "$work" "$report"
)

# OpenWrt installs from an APK index. apk-tools 3.0.5 stores the first
# 20 bytes of the index's 32-byte package identity as C:Q1 (base64).
# Direct APK installs use a different digest; they are not the image
# assembly path. Regenerate the index from the exact build archives.
check_installed_package_identities() (
    local apk=$1 root=$2 repo=$3 keys=$4 scratch=$5
    local database="$root/lib/apk/db/installed"
    local records="$scratch/installed-identities"
    local names="$scratch/installed-identities-names"
    local actual="$scratch/installed-identities-query"
    local index="$scratch/installed-identities-index.adb"
    local metadata="$scratch/installed-identities-index.json"
    local name version identity archive hash
    local -a packages=()
    test -f "$database" && test ! -L "$database" || return 1
    sha256sum "$database" > "$scratch/installed-archives.sha256" || return 1
    LC_ALL=C awk '
        BEGIN { RS=""; FS="\n" }
        {
            name=version=identity=""
            for (i=1; i<=NF; i++) {
                if ($i ~ /^P:/) { if (name!="") exit 1; name=substr($i,3) }
                if ($i ~ /^V:/) { if (version!="") exit 1; version=substr($i,3) }
                if ($i ~ /^C:/) { if (identity!="") exit 1; identity=substr($i,3) }
            }
            if (name !~ /^[A-Za-z0-9][A-Za-z0-9_.+-]*$/ ||
                version !~ /^[A-Za-z0-9][A-Za-z0-9_.+~:-]*$/ ||
                identity !~ /^Q1[A-Za-z0-9+\/=]+$/ || length(identity)!=30 ||
                seen[name]++ || seen_identity[identity]++) exit 1
            printf "%s\t%s\t%s\n",name,version,identity
        }
    ' "$database" > "$records" || return 1
    test -s "$records" || return 1
    # Ensure no installed records were omitted by the identity parser.
    awk -F '\t' '{print $1 "-" $2}' "$records" | LC_ALL=C sort > "$names" || return 1
    "$apk" --root "$root" --no-cache --network=no --logfile=no --repositories-file /dev/null \
        info -v | LC_ALL=C sort > "$actual" || return 1
    cmp -s "$names" "$actual" || fail 'installed APK database inventory differs'
    while IFS=$'\t' read -r name version _; do
        archive="$repo/$name-$version.apk"
        test -f "$archive" || fail "installed package has no build archive: $name-$version"
        packages+=("$archive")
    done < "$records"
    # Preserve the external archive identities separately from the
    # temporary extracted root's installed database and trust anchor.
    sha256sum "${packages[@]}" > "$scratch/installed-package-files.sha256" || return 1
    cat "$scratch/installed-package-files.sha256" >> "$scratch/installed-archives.sha256" || return 1
    # Index generation hashes the actual archives, independently of any
    # stale repository index. All matching archives are authenticated below.
    "$apk" --keys-dir "$keys" --network=no --logfile=no mkndx \
        --output "$index" "$repo"/*.apk || return 1
    "$apk" adbdump --format json "$index" > "$metadata" || return 1
    while IFS=$'\t' read -r name version identity; do
        hash=$(jq -er --arg name "$name" --arg version "$version" '
            [.packages[] | select(.name==$name and .version==$version)] |
            select(length==1) | .[0].hashes | select(test("^[a-f0-9]{64}$"))
        ' "$metadata") || return 1
        test "$identity" = "Q1$(printf '%s' "${hash:0:40}" | xxd -r -p | base64 -w0)" ||
            fail "installed APK identity differs: $name-$version"
    done < "$records"
    "$apk" --keys-dir "$keys" --network=no --logfile=no verify "${packages[@]}" || return 1
    sha256sum -c --quiet "$scratch/installed-archives.sha256" ||
        fail 'installed APK inputs changed during verification'
    printf 'All %s installed APK identities and signatures verified\n' "${#packages[@]}"
)

# Both consumers of the shared hostap ucode library must work from
# their own exact signed package closure. A combined image can otherwise
# conceal an unconditional import supplied by an unrelated package.
check_hostap_common_packages() (
    local apk=$1 repo=$2 keys=$3 arch=$4 work=$5 wpad_version=$6 wifi_version=$7 report=$8 tool_scratch=$9
    local scripts package version other owner
    local common=usr/share/hostap/common.uc
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    mkdir "$work" || return 1
    for package in wpad-basic-mbedtls wifi-scripts; do
        case "$package" in
            wpad-basic-mbedtls) version=$wpad_version; other=wifi-scripts ;;
            wifi-scripts) version=$wifi_version; other=wpad-basic-mbedtls ;;
        esac
        local dest="$work/$package" root="$work/$package/root"
        mkdir -p "$root" || return 1
        local -a installer=("$apk" --allow-untrusted --network=no --logfile=no
            --keys-dir "$keys" --root "$root" --arch "$arch"
            --repositories-file /dev/null --repository "file://$repo/packages.adb")
        "${installer[@]}" add --usermode --initdb --no-scripts "$package=$version" || return 1
        check_installed_package_identities "$apk" "$root" "$repo" "$keys" "$dest" || return 1
        "${installer[@]}" info -e "$package=$version" "hostapd-common=$wpad_version" >/dev/null || return 1
        if "${installer[@]}" info -e "$other" >/dev/null; then
            fail "standalone $package unexpectedly requires $other"
        fi
        owner=$("${installer[@]}" info --who-owns "/$common") || return 1
        test "$owner" = "/$common is owned by hostapd-common-$wpad_version" ||
            fail "shared hostap library has wrong signed package owner: $owner"
        test -f "$root/$common" && test ! -L "$root/$common" ||
            fail 'missing regular shared hostap ucode library'
        cut -f1 "$dest/installed-identities" > "$dest/selected-packages"
        "$scripts/wave7-package-tool.sh" "$tool_scratch" wave7-userspace-closure \
            "$root" "$dest/selected-packages" "$dest/userspace.json" || return 1
        sha256sum -c --quiet "$dest/installed-archives.sha256" || return 1
    done
    cmp -s "$work/wpad-basic-mbedtls/root/$common" "$work/wifi-scripts/root/$common" ||
        fail 'standalone hostap common payloads differ'
    jq -n --rawfile wpad "$work/wpad-basic-mbedtls/installed-identities" \
        --rawfile wifi "$work/wifi-scripts/installed-identities" \
        --slurpfile wpad_report "$work/wpad-basic-mbedtls/userspace.json" \
        --slurpfile wifi_report "$work/wifi-scripts/userspace.json" \
        --arg digest "$(sha256sum "$work/wpad-basic-mbedtls/root/$common" | cut -d' ' -f1)" '
        def packages($input): $input|split("\n")|map(select(length>0)|split("\t")|
            {name:.[0],version:.[1],identity:.[2]});
        {common_sha256:$digest,
         wpad:{installed:packages($wpad),audit:$wpad_report[0]},
         wifi_scripts:{installed:packages($wifi),audit:$wifi_report[0]}}
    ' > "$report" || return 1
    echo WAVE7_STANDALONE_HOSTAP_PACKAGE_CLOSURES_PASS
)

# Every fresh image, including a diagnostic, must pass the same
# complete userspace gate. Standalone package solving is limited to the
# exact authenticated installed archives, not other versions elsewhere
# in the build's repository. Historical receipts remain evidence for
# their original admission, not a new qualification.
check_image_userspace() (
    local apk=$1 root=$2 repo=$3 keys=$4 scratch=$5 arch=$6 evidence=$7
    local scripts work name version wpad_version wifi_version
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    sha256sum -c --quiet "$scratch/installed-archives.sha256" ||
        fail 'authenticated APK inputs changed before image userspace gate'
    work=$(mktemp -d "$scratch/image-userspace.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    "$scripts/wave7-package-tool.sh" "$scratch" wave7-userspace-closure \
        "$root" "$scratch/selected-packages" "$evidence/userspace-closure.json" || return 1
    check_userspace_package_dependencies "$apk" "$root" "$repo" "$keys" "$scratch" "$arch" \
        "$evidence/userspace-closure.json" "$evidence/userspace-package-dependencies.json" || return 1
    mkdir "$work/repo" || return 1
    while IFS=$'\t' read -r name version _; do
        ln -s "$(realpath -e "$repo/$name-$version.apk")" "$work/repo/$name-$version.apk" || return 1
    done < "$scratch/installed-identities"
    # Reuse the index constructed by the full image graph solver from
    # precisely these archives. The standalone audit also authenticates
    # all selected identities against a fresh index of the private repo.
    cp "$scratch/userspace-package-solve/packages.adb" "$work/repo/packages.adb" || return 1
    wpad_version=$(awk -F '\t' '$1=="wpad-basic-mbedtls" {print $2; n++} END {exit n!=1}' \
        "$scratch/installed-identities") || fail 'missing exact wpad version'
    wifi_version=$(awk -F '\t' '$1=="wifi-scripts" {print $2; n++} END {exit n!=1}' \
        "$scratch/installed-identities") || fail 'missing exact wifi-scripts version'
    check_hostap_common_packages "$apk" "$work/repo" "$keys" "$arch" "$work/standalone" \
        "$wpad_version" "$wifi_version" "$evidence/hostap-standalone-packages.json" "$scratch" || return 1
    # Independently compare every standalone name, version and package
    # identity with the original authenticated installed set.
    jq -e --rawfile installed "$scratch/installed-identities" '
        ($installed|split("\n")|map(select(length>0)|split("\t")|
            {key:.[0],value:{version:.[1],identity:.[2]}})|from_entries) as $image |
        all((.wpad.installed + .wifi_scripts.installed)[];
            . as $pkg | $image[$pkg.name]=={version:$pkg.version,identity:$pkg.identity})
    ' "$evidence/hostap-standalone-packages.json" >/dev/null ||
        fail 'standalone userspace identity differs from image'
    sha256sum -c --quiet "$scratch/installed-archives.sha256" ||
        fail 'authenticated APK inputs changed during image userspace gate'
    echo WAVE7_EXACT_IMAGE_USERSPACE_PASS
)

# Verify the original image repository, using only the actual build trust
# anchor. Every explicit package must be the same archive the image used.
check_image_package_authenticity() (
    local tree=$1 root=$2 scratch=$3 release=$4 abi=$5
    shift 5
    local apk="$tree/staging_dir/host/bin/apk"
    local package_repo="$tree/staging_dir/packages/qualcommbe"
    local key="$tree/public-key.pem" installed="$root/etc/apk/keys/public-key.pem"
    local directory candidate archive name version
    for directory in "$root/etc" "$root/etc/apk" "$root/etc/apk/keys"; do
        test -d "$directory" && test ! -L "$directory" || fail 'nonregular image APK trust directory'
    done
    test -f "$key" && test ! -L "$key" && test -f "$installed" && test ! -L "$installed" ||
        fail 'missing exact OpenWrt build public key'
    sha256sum "$key" "$installed" > "$scratch/image-keys.sha256" || return 1
    cmp -s "$key" "$installed" || fail 'image build public key mismatch'
    mkdir "$scratch/image-keys"
    cp "$key" "$scratch/image-keys/"
    check_selected_packages "$tree/.config" "$tree/tmp/.packageinfo" "$apk" "$root" "$scratch" || return 1
    check_installed_package_identities "$apk" "$root" "$package_repo" "$scratch/image-keys" "$scratch" || return 1
    check_installed_kernel_abi "$scratch/installed-identities" "$scratch/installed-identities-index.json" "$release" "$abi" || return 1
    check_installed_kernel_payload "$apk" "$root" "$package_repo" "$scratch" "$release" || return 1
    # Match the explicit files to the authenticated *installed* archive,
    # even when the caller uses a different path for the same package.
    for candidate in "$@"; do
        archive="$package_repo/${candidate##*/}"
        if ! { test -f "$candidate" && test -f "$archive" && cmp -s "$candidate" "$archive"; }; then
            fail "explicit APK differs from image repository: $candidate"
        fi
        awk -F '\t' -v file="${archive##*/}" '$1 "-" $2 ".apk"==file {n++} END {exit n!=1}' \
            "$scratch/installed-identities" || fail "explicit APK is not installed: $candidate"
    done
    cat "$scratch/image-keys.sha256" >> "$scratch/installed-archives.sha256"
    sha256sum -c "$scratch/installed-archives.sha256" > /dev/null || return 1
)

# Independently reproduce the actual selected image DTBs through the
# OpenWrt Device/Build/dtb rules. A FIT containing the same altered DTB
# as a staged file must not qualify as a build of the pinned board.
check_image_dtb_replay() (
    local tree=$1 kernel=$2 scratch=$3
    shift 3
    local replay input name
    local -a targets=()
    (( $# > 0 )) || fail 'at least one selected DTB required'
    replay=$(mktemp -d "$scratch/dtb-replay.XXXXXXXX")
    trap 'rm -rf -- "$replay"' EXIT
    cat > "$replay/replay.mk" <<'MAKE'
.PHONY: replay-dtb
replay-dtb: export PATH := $(TARGET_PATH)
replay-dtb: $(REPLAY_TARGETS)
	test "$$(realpath -e "$(LINUX_DIR)")" = "$(EXPECTED_KERNEL)"
MAKE
    for input in "$@"; do
        name=${input##*/}
        [[ "$name" =~ ^image-ipq5332-acer-wave7-native-(5g|6g)(-coldboot)?(-initramfs)?\.dtb$ ]] ||
            fail "invalid selected DTB name: $name"
        test -f "$input" && test ! -L "$input" || fail "missing regular DTB: $input"
        targets+=("$replay/$name")
    done
    make -C "$tree/target/linux/qualcommbe/image" "TOPDIR=$tree" "KDIR=$replay" \
        "EXPECTED_KERNEL=$kernel" "REPLAY_TARGETS=${targets[*]}" \
        -f Makefile -f "$replay/replay.mk" V=s -j1 replay-dtb > "$scratch/dtb-replay.log" 2>&1 ||
        fail 'independent selected OpenWrt DTB build failed'
    for input in "$@"; do
        cmp -s "$input" "$replay/${input##*/}" ||
            fail "DTB differs from original selected OpenWrt image rule: $input"
        printf 'Exact independently rebuilt DTB: %s\n' "${input##*/}"
    done
)

# Install the actual selected packages again under a fresh private root
# and run OpenWrt's own root preparation, including postinstall scripts,
# alternatives, service links and the selected board firmware overlay.
# No compiler, existing rootfs cache, or staged target root is used.
check_image_root_replay() (
    local tree=$1 root=$2 scratch=$3 report=$4
    local replay scripts epoch username uid_start gid_start report_dir overlay=${5:-$1/files}
    local -a id_map=() sandbox
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    replay=$(mktemp -d "$scratch/root-replay.XXXXXXXX")
    trap 'rm -rf -- "$replay"' EXIT
    mkdir "$replay/root" "$replay/keys"
    cp "$tree/public-key.pem" "$replay/keys/"
    # Image preparation's generated directories use the normal OpenWrt
    # build umask, not the admission receipt's private umask. The outer
    # mktemp directory remains private.
    umask 022
    if (( EUID != 0 )); then
        username=$(id -un) || return 1
        uid_start=$(getsubids "$username" | awk '$4 >= 65536 && !found++ { print $3 }') ||
            fail 'signed root replay requires a subordinate UID range'
        gid_start=$(getsubids -g "$username" | awk '$4 >= 65536 && !found++ { print $3 }') ||
            fail 'signed root replay requires a subordinate GID range'
        [[ $uid_start =~ ^[0-9]+$ && $gid_start =~ ^[0-9]+$ ]] ||
            fail 'signed root replay requires 65536 subordinate UIDs and GIDs'
        id_map=(unshare --map-root-user "--map-users=1:$uid_start:65536" "--map-groups=1:$gid_start:65536" --)
    fi
    sandbox=("${id_map[@]}" bwrap --die-with-parent --unshare-net --ro-bind / /
        --tmpfs /run --tmpfs /tmp --dev /dev --proc /proc --bind "$replay" "$replay")
    cat > "$replay/replay.mk" <<'MAKE'
.PHONY: replay-image-root
replay-image-root:
	mkdir -p "$(VERIFY_ROOT)/tmp"
	$(call apk,$(VERIFY_ROOT)) add --no-cache --initdb --no-scripts --arch $(ARCH_PACKAGES) --repositories-file /dev/null --repository file://$(PACKAGE_DIR_ALL)/packages.adb $(APK_INSTALL_ARGS)
	rm -rf "$(VERIFY_ROOT)/run"
	$(call prepare_rootfs,$(VERIFY_ROOT),$(VERIFY_OVERLAY))
MAKE
    epoch=$(cd "$tree" && scripts/get_source_date_epoch.sh)
    [[ "$epoch" =~ ^[0-9]+$ ]] || fail 'invalid image source epoch'
    "${sandbox[@]}" -- make -C "$tree" OPENWRT_BUILD=1 -f Makefile -f "$replay/replay.mk" \
        "VERIFY_ROOT=$replay/root" "VERIFY_OVERLAY=$overlay" "APK_KEYS=$replay/keys" "SOURCE_DATE_EPOCH=$epoch" \
        -j1 V=s replay-image-root > "$scratch/root-replay.log" 2>&1 ||
        fail 'independent signed root installation failed'
    check_selected_packages "$tree/.config" "$tree/tmp/.packageinfo" \
        "$tree/staging_dir/host/bin/apk" "$replay/root" "$replay" || return 1
    # An image may have been queried by APK before the final link.
    # Reproduce that exact optional build operation inside the private
    # replay only. The inventory still compares both directories, modes
    # and contents, and rejects any unexpected cache files.
    if [[ -d "$root/tmp/cache/apk" && ! -L "$root/tmp/cache" && ! -L "$root/tmp/cache/apk" ]]; then
        "$tree/staging_dir/host/bin/apk" --root "$replay/root" --network=no --logfile=no \
            --repositories-file /dev/null query --installed --fields name --format json '*' > /dev/null ||
            return 1
    fi
    test -s "$scratch/wave7-tools/manifest.json" || fail 'missing prepared root inventory verifier'
    report_dir=$(realpath -e -- "$(dirname -- "$report")") || return 1
    "${sandbox[@]}" --bind "$report_dir" "$report_dir" -- \
        "$scripts/wave7-package-tool.sh" "$scratch" wave7-root-inventory \
        "$replay/root" "$root" "$report" || return 1
)

reject_match() {
    if rg -q "$1" "$2"; then
        fail "unexpected matching content in $2: $1"
    else
        test "$?" -eq 1
    fi
}

# Qualify a published main-branch source, not a local or campaign-only
# checkpoint. The caller must fetch origin/main before the acceptance run.
# Observe the actual remote ref, not a stale or locally fabricated tracking
# branch. Fetch exactly the observed head without updating FETCH_HEAD.
check_remote_source() {
    local repo=$1 revision=$2 ref=$3 head remote
    [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || fail 'full source revision required'
    git check-ref-format "$ref" || fail 'invalid source ref'
    remote=$(git -C "$repo" ls-remote --refs --exit-code origin "$ref") ||
        fail "source ref is not published: $ref"
    head=${remote%%$'\t'*}
    [[ "$head" =~ ^[0-9a-f]{40}$ && "$remote" == "$head"$'\t'"$ref" ]] ||
        fail 'ambiguous remote source head'
    git -C "$repo" fetch --no-tags --no-write-fetch-head origin "$head" ||
        fail 'cannot fetch observed source head'
    test "$(git -C "$repo" cat-file -t "$revision")" = commit ||
        fail 'source revision is not a commit'
    git -C "$repo" merge-base --is-ancestor "$revision" "$head" ||
        fail "source is not in published history: $ref"
    printf '%s\t%s\n' "$head" "$ref"
}

check_published_source() {
    check_remote_source "$1" "$2" refs/heads/main
}

# The diagnostic may use only the integration ref named in the immutable
# OpenWrt pin, never a local checkpoint or a different remote branch.
check_diagnostic_source() {
    local repo=$1 revision=$2 pin=$3 ref
    local -a refs
    mapfile -t refs < <(sed -n 's/^WIRELESS_REDOX_SOURCE_REF:=//p' "$pin")
    [[ ${#refs[@]} == 1 ]] || fail 'one diagnostic source ref required'
    ref=${refs[0]}
    [[ "$ref" == refs/heads/integration/wave7-* ]] || fail 'invalid diagnostic integration ref'
    check_remote_source "$repo" "$revision" "$ref"
}

# The AP package can follow the pinned integration branch during bring-up
# or the published driver once it lands. Do not infer either from HEAD.
check_coldboot_ap_source() {
    local -a refs
    mapfile -t refs < <(sed -n 's/^WIRELESS_REDOX_SOURCE_REF:=//p' "$3")
    if [[ ${#refs[@]} == 1 && ${refs[0]} == refs/heads/main ]]; then
        check_published_source "$1" "$2"
    else
        check_diagnostic_source "$1" "$2" "$3"
    fi
}

# Reconstruct only the manifest-verified firmware overlay in private scratch.
# Leave the image's compiler worktree free of the RF binary and vendor files.
prepare_coldboot_ap_replay_overlay() (
    local tree=$1 config=$2 firmware=$3 output=$4
    local stage="$tree/scripts/wave7/stage-firmware.sh"
    [[ -d $firmware && $firmware != "$tree" && $firmware != "$tree/"* ]] ||
        fail 'AP replay firmware must be outside the OpenWrt worktree'
    "$stage" verify-ap-root "$firmware" "$config" || return 1
    # OpenWrt preserves the overlay's directory modes when it installs it.
    # The caller's scratch directory stays private.
    umask 022
    mkdir "$output" || return 1
    mkdir -p "$output/lib/firmware" || return 1
    cp -a -- "$firmware/lib/firmware/ath12k" "$output/lib/firmware/" || return 1
    "$stage" verify-ap-root "$output" "$config"
)

# Verify the installed selector and program against the exact committed
# OpenWrt helper, authenticated driver APK, and independently reviewed RF
# input. The reviewed binary itself is a firmware overlay, not an APK file.
check_coldboot_ap_profile() (
    local tree=$1 revision=$2 root=$3 driver=$4 config=$5 scratch=$6 review=$7 measurements=$8
    local selector=etc/wave7/native-radio-firmware-ap.sha256 helper=lib/functions/wave7-native-ap.sh
    local relative=IPQ5332/hw1.0/wave7-rf-v1.bin
    local profile="$root/lib/firmware/ath12k/$relative" file path tools pin digest
    tools=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    pin=$("$tree/scripts/wave7/stage-firmware.sh" selected-ap-rf-sha256 "$config") ||
        fail 'AP build is missing the exact RF pin'
    [[ $pin =~ ^[0-9a-f]{64}$ ]] || fail 'invalid AP build pin'
    for path in "$selector" "$helper"; do
        for file in "$driver/$path" "$root/$path"; do
            [[ -f $file && ! -L $file && -s $file && $(stat -c %a "$file") == 644 ]] ||
                fail "invalid installed AP policy file: $path"
        done
        cmp -s "$driver/$path" "$root/$path" || fail "AP policy differs from signed package: $path"
    done
    git -C "$tree" show "$revision:package/kernel/wireless-redox/files/wave7-native-ap.sh" |
        cmp -s - "$root/$helper" || fail 'AP helper differs from committed OpenWrt source'
    printf '%s  %s\n' "$pin" "$relative" | cmp -s - "$root/$selector" ||
        fail 'installed AP selector differs from configured RF pin'
    [[ -f $profile && ! -L $profile && $(stat -c %s "$profile") == 76 ]] ||
        fail 'missing original AP RF binary'
    digest=$(sha256sum "$profile") || return 1
    [[ ${digest%% *} == "$pin" ]] || fail 'installed AP RF binary differs from build'
    "$tools/wave7-package-tool.sh" "$scratch" wave7-rf-profile --firmware-root "$root" \
        "$review" "$measurements" "$scratch/replayed-rf.bin" >/dev/null || fail 'failed to replay AP RF profile'
    cmp -s "$scratch/replayed-rf.bin" "$profile" || fail 'installed AP RF binary differs from review'
    printf '%s\n' "$pin"
)

# A newly added patch or source file is just as significant as a tracked
# modification. Ignore normal generated build outputs, not source overlays.
check_clean_tree() {
    local tree=$1 status
    status=$(git -C "$tree" status --porcelain=v1 --untracked-files=all) || return 1
    test -z "$status" || fail "OpenWrt source differs from recorded revision: $status"
}

selected_profile() {
    local config=$1 package=$2 feature pkg
    rg -Fxq 'CONFIG_TARGET_qualcommbe_ipq53xx_DEVICE_acer_wave7_native=y' "$config" ||
        fail 'native Wave7 device profile required'
    reject_match '^CONFIG_TARGET_(MULTI_PROFILE|PER_DEVICE_ROOTFS|ROOTFS_INITRAMFS_SEPARATE|qualcommbe_ipq53xx_DEVICE_acer_wave7(_native_coldboot)?)=[ym]$' "$config"
    rg -Fxq 'CONFIG_EXTERNAL_CPIO=""' "$config" || fail 'external initramfs root is not the selected image root'
    for feature in CONFIG_TARGET_ROOTFS_SQUASHFS CONFIG_TARGET_ROOTFS_INITRAMFS \
        CONFIG_TARGET_INITRAMFS_COMPRESSION_LZMA CONFIG_KERNEL_RUST CONFIG_EXTERNAL_SCCACHE CONFIG_SIGNED_PACKAGES CONFIG_SIGNATURE_CHECK CONFIG_SIGN_EACH_PACKAGE \
        CONFIG_DRIVER_11AC_SUPPORT CONFIG_DRIVER_11AX_SUPPORT CONFIG_DRIVER_11BE_SUPPORT \
        CONFIG_WIFI_SCRIPTS_UCODE; do
        rg -Fxq "$feature=y" "$config" || fail "missing $feature=y"
    done
    rg -Fxq 'CONFIG_EXTERNAL_SCCACHE_COMMAND="/usr/local/libexec/sccache-client"' "$config" ||
        fail 'managed compiler wrapper required'
    for pkg in "$package" iw wifi-scripts wireless-regdb wireless-dfs-store wpad-basic-mbedtls hostapd-common \
        ucode-mod-nl80211 ucode-mod-rtnl ucode-mod-ubus kmod-qrtr kmod-qrtr-smd \
        kmod-qrtr-mhi kmod-mhi-bus kmod-crypto-cmac kmod-qcom-ppe; do
        rg -Fxq "CONFIG_PACKAGE_$pkg=y" "$config" || fail "missing built-in image package $pkg"
    done
    reject_match '^CONFIG_PACKAGE_kmod-(ath12k|ath|mac80211|cfg80211|qcom-qmi-helpers|wireless-redox-qualification|wireless-redox-ath12k-coldboot)=[ym]$' "$config"
}

# These are the actual synchronous transform/provider prerequisites of
# kernel/probe/crypto_helper.c on the Wave7 kernel. CMAC is a separate
# dynamically allocated provider, unlike the built-in CCM/GCM and ARC4.
check_kernel_crypto() {
    local config=$1 feature
    for feature in CRYPTO_AEAD CRYPTO_HASH CRYPTO_MANAGER CRYPTO_AES CRYPTO_CTR \
        CRYPTO_CCM CRYPTO_GCM CRYPTO_GHASH CRYPTO_LIB_AES CRYPTO_LIB_ARC4 \
        CRYPTO_LIB_GF128MUL CRC32; do
        rg -Fxq "CONFIG_$feature=y" "$config" || fail "missing built-in $feature"
    done
    rg -qx 'CONFIG_CRYPTO_CMAC=[ym]' "$config" || fail 'missing CMAC provider'
}

# C boundary frames are enforced by the target compiler; Rust frames
# additionally use the emitted metadata in the real package recipe.
# Exact Kbuild witnesses needed by later retained-image module builds.
kernel_build_abi_receipt() {
    local kernel=$1
    sha256sum "$kernel/.config" "$kernel/Module.symvers" \
        "$kernel/rust/libkernel.rmeta" "$kernel/include/generated/autoconf.h"
}

check_kernel_frame_gate() {
    local config=$1
    rg -Fxq CONFIG_FRAME_WARN=2048 "$config" || fail "expected 2048-byte production kernel frame threshold"
    rg -Fxq CONFIG_WERROR=y "$config" || fail "kernel frame warnings must be fatal"
}

# Socket-family and crypto algorithm availability are not proven by a
# successful ELF symbol closure: they are selected dynamically at runtime.
# Built-in providers need no APK module or autoload entry. Modular
# transport providers must retain the target's normal OpenWrt autoload,
# and the actual module must advertise the corresponding protocol alias.
check_dynamic_provider() (
    local config=$1 root=$2 release=$3 feature=$4 filename=$5 alias=$6 autoload=$7
    local binary="$root/lib/modules/$release/$filename" name
    name=${filename%.ko}
    name=${name//-/_}
    if rg -Fxq "CONFIG_$feature=y" "$config"; then
        return 0
    fi
    rg -Fxq "CONFIG_$feature=m" "$config" || fail "missing dynamic provider $feature"
    test -s "$binary" && test -f "$binary" && test ! -L "$binary" ||
        fail "missing regular provider $filename"
    test "$(modinfo -F name "$binary")" = "$name" || fail "wrong provider module $filename"
    if [[ -n "$alias" ]]; then
        modinfo -F alias "$binary" | rg -Fxq "$alias" || fail "missing provider alias $alias"
    fi
    if [[ "$autoload" == yes ]]; then
        shopt -s nullglob
        local files=("$root/etc/modules.d/"* "$root/etc/modules-boot.d/"*)
        (( ${#files[@]} )) || fail "no provider autoload entries"
        awk -v expected="$name" '
            { name=$1; gsub(/-/, "_", name); if (name==expected) found=1 }
            END { exit !found }
        ' "${files[@]}" || fail "missing provider autoload: $name"
    fi
)

check_dynamic_providers() {
    local config=$1 root=$2 release=$3
    check_dynamic_provider "$config" "$root" "$release" QRTR qrtr.ko net-pf-42 yes || return 1
    check_dynamic_provider "$config" "$root" "$release" QRTR_SMD qrtr-smd.ko rpmsg:IPCRTR yes || return 1
    check_dynamic_provider "$config" "$root" "$release" QRTR_MHI qrtr-mhi.ko mhi:IPCR yes || return 1
    check_dynamic_provider "$config" "$root" "$release" MHI_BUS mhi.ko '' yes || return 1
    # Wired management is an independent prerequisite of both Wave7
    # images. A closed wireless import graph cannot prove Ethernet
    # controller availability or its normal boot-time module load.
    check_dynamic_provider "$config" "$root" "$release" QCOM_PPE qcom-ppe.ko '' yes || return 1
    # The crypto API can request CMAC on demand, so its real alias is
    # sufficient; an autoload entry is not a necessary restriction.
    check_dynamic_provider "$config" "$root" "$release" CRYPTO_CMAC cmac.ko crypto-cmac no
}

# Both the package and the extracted image must carry exactly the same policy.
# Reuse the board's real boot parser and autoload gate, not a second grammar.
check_policy() {
    local boot=$1 root=$2 module=$3 layout=$4 marker="$2/etc/wave7/native-radio-policy"
    test -f "$marker" && test ! -L "$marker" || fail "missing regular policy marker: $marker"
    printf '%s %s\n' "$module" "$layout" | cmp -s - "$marker" || fail "wrong policy marker: $marker"
    sh -c '
        . "$1"
        [ "$(wave7_native_radio_policy "$2/etc/wave7/native-radio-policy")" = "$3 $4" ] &&
            wave7_native_radio_no_autoload "$2/etc"
    ' sh "$boot" "$root" "$module" "$layout" || fail "invalid boot policy or competing autoload: $root"
}

# The installed base-files version must name the exact source commit.
# getver.sh's numerical upstream count may change when a branch is
# published; the unique commit suffix is the immutable build identity.
check_image_source_revision() (
    local tree=$1 revision=$2 root=$3 version suffix path
    local -a lines
    [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || fail 'full OpenWrt source revision required'
    for path in etc/openwrt_version etc/openwrt_release; do
        test -f "$root/$path" && test ! -L "$root/$path" ||
            fail "missing regular image source identity: $path"
    done
    mapfile -t lines < "$root/etc/openwrt_version"
    [[ ${#lines[@]} == 1 && "${lines[0]}" =~ ^r[0-9]+(\+[0-9]+)?-([0-9a-f]{7,40})$ ]] ||
        fail 'invalid installed OpenWrt source version'
    version=${lines[0]}
    suffix=${BASH_REMATCH[2]}
    printf '%s\n' "$version" | cmp -s - "$root/etc/openwrt_version" ||
        fail 'noncanonical installed OpenWrt version'
    [[ "$revision" == "$suffix"* && "$(git -C "$tree" rev-parse --verify "$suffix^{commit}")" == "$revision" ]] ||
        fail 'installed OpenWrt source version differs from pinned commit'
    mapfile -t lines < <(rg '^DISTRIB_REVISION=' "$root/etc/openwrt_release")
    [[ ${#lines[@]} == 1 && "${lines[0]}" == "DISTRIB_REVISION='$version'" ]] ||
        fail 'installed OpenWrt release revision differs from version'
    printf 'Exact installed OpenWrt source revision: %s (%s)\n' "$version" "$revision"
)

# Physical admission is owned by the actual installed preinit/init
# scripts, not just the marker and configuration. Verify their original
# committed bytes, executable modes and service links independently of
# the signed APK/root replay.
check_boot_policy_source() (
    local tree=$1 revision=$2 root=$3 scratch=$4
    local prefix=target/linux/qualcommbe/ipq53xx/base-files
    local entry meta mode kind object path target actual
    local count=0
    git -C "$tree" ls-tree -rz "$revision" -- \
        "$prefix/etc/init.d" "$prefix/etc/rc.d" \
        "$prefix/lib/functions" "$prefix/lib/preinit" > "$scratch/boot-policy-source.tree" ||
        fail 'cannot enumerate original Wave7 boot policy'
    while IFS= read -r -d '' entry; do
        meta=${entry%%$'\t'*}
        path=${entry#*$'\t'}
        read -r mode kind object <<< "$meta"
        [[ "$kind" == blob && "$path" == "$prefix/"* ]] ||
            fail 'invalid original Wave7 boot-policy entry'
        path=${path#"$prefix/"}
        target="$root/$path"
        git -C "$tree" cat-file blob "$object" > "$scratch/boot-policy-source.blob" ||
            fail "cannot read original Wave7 boot policy: $path"
        case "$mode" in
            100644|100755)
                test -f "$target" && test ! -L "$target" ||
                    fail "missing regular installed boot policy: $path"
                actual=$(stat -c '%a' "$target") || return 1
                [[ "$actual" == "${mode#100}" ]] ||
                    fail "installed boot policy mode differs: $path"
                cmp -s "$scratch/boot-policy-source.blob" "$target" ||
                    fail "installed boot policy bytes differ: $path"
                ;;
            120000)
                test -L "$target" ||
                    fail "missing installed boot-policy link: $path"
                readlink -n "$target" | cmp -s "$scratch/boot-policy-source.blob" - ||
                    fail "installed boot-policy link differs: $path"
                ;;
            *) fail "unsupported original boot-policy mode: $path ($mode)" ;;
        esac
        count=$((count + 1))
    done < "$scratch/boot-policy-source.tree"
    (( count > 0 )) || fail 'missing original Wave7 boot policy'
    printf 'Exact committed Wave7 boot policy: %s entries\n' "$count"
)

# Both the netifd wireless lifecycle policy and hostap support scripts
# are copied by OpenWrt package install recipes, not compiled. A signed
# archive and its exact image replay can nevertheless both contain an
# older policy. Replay those actual recipes against the admitted source
# and config, compare every archive entry, then match every installed
# payload inode to that replay. The build context may differ from the
# recipe source only in an explicitly isolated package regression.
check_wireless_script_package_sources() (
    local tree=$1 source_tree=$2 root=$3 repo=$4 keys=$5 scratch=$6 report=$7
    local apk="$tree/staging_dir/host/bin/apk" scripts work package recipe
    local version archive replay extract list revision
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    check_clean_tree "$source_tree"
    revision=$(git -C "$source_tree" rev-parse HEAD)
    sha256sum -c --quiet "$scratch/installed-archives.sha256" ||
        fail 'authenticated APK inputs changed before script source replay'
    work=$(mktemp -d "$scratch/script-source.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    umask 022
    # Extract the actual committed recipe directories. Even an ignored
    # file in a source checkout must not become an authorized payload.
    mkdir "$work/source"
    git -C "$source_tree" archive "$revision" -- \
        package/network/config/wifi-scripts package/network/services/hostapd |
        tar -xf - -C "$work/source" || fail 'cannot extract committed wireless install recipes'
    for package in wifi-scripts hostapd-common; do
        case "$package" in
            wifi-scripts) recipe=package/network/config/wifi-scripts ;;
            hostapd-common) recipe=package/network/services/hostapd ;;
        esac
        version=$(awk -F '\t' -v owner="$package" '$1==owner {print $2; n++} END {exit n!=1}' \
            "$scratch/installed-identities") || fail "missing exact $package identity"
        archive="$repo/$package-$version.apk"
        "$apk" --keys-dir "$keys" --network=no --logfile=no verify "$archive" || return 1
        replay="$work/$package-replay"
        extract="$work/$package-extract"
        mkdir "$replay" "$extract"
        cat > "$work/replay.mk" <<'MAKE'
define wave7-install-rule
.PHONY: wave7-script-install
wave7-script-install:
$(call Package/$(VERIFY_PACKAGE)/install,$(VERIFY_DEST))
endef
$(eval $(wave7-install-rule))
MAKE
        make -s -C "$work/source/$recipe" "TOPDIR=$tree" -f Makefile -f "$work/replay.mk" \
            "VERIFY_PACKAGE=$package" "VERIFY_DEST=$replay" -j1 wave7-script-install \
            > "$work/$package-install.log" 2>&1 ||
            { cat "$work/$package-install.log" >&2; fail "cannot replay $package install recipe"; }
        "$apk" --allow-untrusted extract --destination "$extract" --no-chown "$archive" || return 1
        # package-pack.mk adds the list after Package/install. Validate its
        # precise file/link inventory independently of the packaging locale.
        list="lib/apk/packages/$package.list"
        test -f "$extract/$list" && test ! -L "$extract/$list" ||
            fail "missing generated $package payload list"
        (cd "$replay"; find . -type f,l -printf '/%P\n' | LC_ALL=C sort) > "$work/expected.list"
        LC_ALL=C sort "$extract/$list" > "$work/actual.list"
        cmp -s "$work/expected.list" "$work/actual.list" ||
            fail "signed $package payload list differs from original recipe"
        install -D -m 0644 "$extract/$list" "$replay/$list"
        "$scripts/wave7-package-tool.sh" "$scratch" wave7-root-inventory \
            "$replay" "$extract" "$work/$package-archive.json" ||
            fail "signed $package payload differs from original recipe"
        "$scripts/wave7-package-tool.sh" "$scratch" wave7-root-inventory \
            --verify-payload "$replay" "$root" "$work/$package-image.json" ||
            fail "installed $package payload differs from original recipe"
    done
    jq -n --arg revision "$revision" \
        --slurpfile wifi_archive "$work/wifi-scripts-archive.json" \
        --slurpfile wifi_image "$work/wifi-scripts-image.json" \
        --slurpfile common_archive "$work/hostapd-common-archive.json" \
        --slurpfile common_image "$work/hostapd-common-image.json" \
        '{openwrt_source:$revision,
          wifi_scripts:{archive:$wifi_archive[0],image:$wifi_image[0]},
          hostapd_common:{archive:$common_archive[0],image:$common_image[0]}}' > "$report"
    sha256sum -c --quiet "$scratch/installed-archives.sha256" ||
        fail 'authenticated APK inputs changed during script source replay'
    test "$(git -C "$source_tree" rev-parse HEAD)" = "$revision" ||
        fail 'wireless script source changed during replay'
    check_clean_tree "$source_tree"
    echo WAVE7_WIRELESS_SCRIPT_SOURCE_REPLAY_PASS
)

check_source_archive() (
    local repo=$1 tree=$2 archive=$3 source_revision=$4 work=$5 prepared=$6 module=$7 prefix
    # Verify the exact extracted source against the pinned Git tree,
    # including file names, contents, symlink destinations and executable bits.
    mkdir "$work/pinned" "$work/download"
    prefix="wireless-redox-$source_revision"
    git -C "$repo" archive --prefix="$prefix/" "$source_revision" |
        tar -xf - -C "$work/pinned"
    tar -xf "$archive" -C "$work/download"
    diff -qr --no-dereference "$work/pinned" "$work/download"
    for dir in pinned download; do
        (cd "$work/$dir"; find . -printf '%P\t%y\t%m\n' | LC_ALL=C sort) > "$work/$dir.modes"
    done
    cmp -s "$work/pinned.modes" "$work/download.modes" || fail 'source archive file modes differ'
    cmp "$work/download/$prefix/kernel/probe/patches/0002-genl-native-dispatch.patch" \
        "$tree/target/linux/qualcommbe/patches-6.18/0508-netlink-native-family-dispatch-and-socket-cookie.patch"
    check_prepared_source "$tree" "$work/pinned/$prefix" "$prepared" "$module" "$work"
)

check_prepared_source() {
    local tree=$1 pinned=$2 prepared=$3 module=$4 work=$5 arch scripts
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$tree/.config")
    "$scripts/wave7-package-tool.sh" "$work" wave7-source-inventory \
        "$pinned" "$prepared" "$module" "$arch"
}

# Both driver and privileged userspace daemon must originate in the
# same pinned workspace. Bind the actual vendored archive, full prepared
# source tree and Cargo install output, then replay OpenWrt's real strip.
dfs_vendor_archive() (
    local tree=$1 pin="$1/package/kernel/wireless-redox/source.mk" version archive hash
    version=$(sed -n 's/^WIRELESS_REDOX_VERSION:=//p' "$pin")
    [[ $version =~ ^[a-zA-Z0-9][a-zA-Z0-9_.+~-]*$ ]] || fail 'invalid shared DFS version'
    archive="$tree/dl/wireless-dfs-store-$version-vendor.tar.zst"
    test -f "$archive" && test ! -L "$archive" || fail 'missing exact DFS vendor archive'
    hash=$(sha256sum "$archive") || return 1
    test "$(sed -n 's/^WIRELESS_REDOX_DFS_VENDOR_HASH:=//p' "$pin")" = "${hash%% *}" ||
        fail 'DFS vendor archive differs from shared source pin'
    printf '%s\n' "$archive"
)

check_dfs_package_source() (
    local tree=$1 kernel=$2 pinned=$3 work=$4 packaged=$5
    local vendor package_dir="$1/package/utils/wireless-dfs-store" version prepared installed target profile path
    local -a paths
    vendor=$(dfs_vendor_archive "$tree") || return 1
    version=${vendor##*/wireless-dfs-store-}
    version=${version%-vendor.tar.zst}
    mkdir "$work/dfs-vendor" || return 1
    tar --zstd -xf "$vendor" -C "$work/dfs-vendor" || return 1
    test "$(find "$work/dfs-vendor" -mindepth 1 -maxdepth 1 -printf '%f\n')" = "wireless-dfs-store-$version" ||
        fail 'unexpected DFS vendor archive root'
    # Resolve the original package's actual Cargo install paths/profile.
    cat > "$work/dfs-paths.mk" <<'MAKE'
.PHONY: wave7-dfs-build-paths
wave7-dfs-build-paths:
	@printf '%s\n' "$(PKG_BUILD_DIR)" "$(PKG_INSTALL_DIR)" "$(RUSTC_TARGET_ARCH)" "$(CARGO_PKG_PROFILE)"
MAKE
    make -s -C "$package_dir" "TOPDIR=$tree" -f Makefile -f "$work/dfs-paths.mk" \
        wave7-dfs-build-paths > "$work/dfs-build-paths.txt" || return 1
    mapfile -t paths < "$work/dfs-build-paths.txt"
    test "${#paths[@]}" = 4 || fail 'invalid DFS build path inventory'
    prepared=${paths[0]}
    installed=${paths[1]}
    target=${paths[2]}
    profile=${paths[3]}
    [[ "$prepared" == "$(dirname "$(dirname "$kernel")")/wireless-dfs-store-$version" &&
       "$installed" == "$prepared/ipkg-install" &&
       "$target" =~ ^[a-zA-Z0-9_+-]+$ && "$profile" =~ ^[a-zA-Z0-9_-]+$ ]] ||
        fail 'DFS package build paths differ from exact target tree'
    [[ $profile != dev ]] || profile=debug
    local linked="$prepared/target/$target/$profile/wireless-dfs-store"
    local executable="$installed/bin/wireless-dfs-store"
    for path in "$linked" "$executable" "$packaged"; do
        test -f "$path" && test ! -L "$path" && test -x "$path" ||
            fail "missing regular DFS executable: $path"
    done
    cmp -s "$linked" "$executable" || fail 'DFS cargo install differs from original linked executable'
    sha256sum "$vendor" "$tree/package/kernel/wireless-redox/source.mk" "$package_dir/Makefile" \
        "$tree/staging_dir/host/bin/cargo" "$linked" "$executable" > "$work/dfs-inputs.sha256" || return 1
    check_dfs_prepared "$tree" "$pinned" "$work" > "$work/dfs-source.log" || return 1
    local scripts
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    "$scripts/wave7-package-tool.sh" "$work" wave7-source-inventory \
        dfs-metadata "$work/dfs-vendor/wireless-dfs-store-$version" "$tree/staging_dir/host/bin/cargo" \
        "$work/dfs-cargo-metadata.json" >> "$work/dfs-source.log" || return 1
    cat "$work/dfs-source.log"
    replay_package_stripping "$tree" "$package_dir" "$executable" "$packaged" \
        usr/sbin/wireless-dfs-store "$work" "$work/dfs-rstrip.log" ||
        fail 'packaged DFS executable differs from actual stripped Cargo output'
    sha256sum -c --quiet "$work/dfs-inputs.sha256" || fail 'DFS build inputs changed during verification'
    echo 'WAVE7 EXACT DFS SOURCE AND PACKAGED EXECUTABLE PASS'
)

check_dfs_prepared() (
    local tree=$1 pinned=$2 work=$3 arch scripts prepared archived
    arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$tree/.config")
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    IFS= read -r prepared < "$work/dfs-build-paths.txt"
    archived="$work/dfs-vendor/${prepared##*/}"
    sha256sum -c --quiet "$work/dfs-inputs.sha256" || fail 'DFS build inputs changed'
    "$scripts/wave7-package-tool.sh" "$work" wave7-source-inventory \
        dfs "$pinned" "$archived" "$prepared" "$arch"
)

# Use the actual Kbuild result, not a grep of Makefile syntax: a composite
# can be selected by a conditional variable or other ordinary Kbuild rule.
check_kbuild_module() (
    local directory=$1 module=$2 packaged=$3 scratch=$4 entry original
    local -a entries
    mapfile -t entries < "$directory/modules.order"
    test "${#entries[@]}" -eq 1 || fail 'Kbuild did not select exactly one module'
    entry=${entries[0]}
    if [[ "$entry" != /* ]]; then entry="$directory/$entry"; fi
    test -f "$entry" && test -f "$directory/$module.o" || fail "missing actual composite object"
    test "$(realpath -e "$entry")" = "$(realpath -e "$directory/$module.o")" ||
        fail 'Kbuild selected another module'
    original="$directory/$module.ko"
    test -f "$original" && test ! -L "$original" &&
        test "$(modinfo -F name "$original")" = "$module" ||
        fail 'incorrect linked Kbuild module identity'
    llvm-objcopy --dump-section ".note.gnu.build-id=$scratch/kbuild.note" "$original" /dev/null || fail "missing original linked build ID"
    llvm-objcopy --dump-section ".note.gnu.build-id=$scratch/apk.note" "$packaged" /dev/null || fail "missing packaged build ID"
    if ! { test -s "$scratch/kbuild.note" && cmp -s "$scratch/kbuild.note" "$scratch/apk.note"; }; then
        fail 'packaged module lost or changed its linked build ID'
    fi
)

# Independently qualify the actual unstripped linked ELF and each Rust
# compilation unit. Missing metadata in a constituent must not be hidden
# by the other constituents' surviving metadata in the final module.
check_kbuild_stack() (
    local directory=$1 module=$2 checker
    checker="$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../kernel/probe/check-stack.sh"
    "$checker" 2048 \
        "$directory/"{module,wireless_ieee80211,wireless_mac80211,wireless_cfg80211,wireless_ath12k}.o \
        "$directory/$module.ko"
)

# The installed or tmpfs artifact must retain the complete linked frame
# inventory after stripping. Local symbols can legitimately disappear;
# compare the per-entry size multiset, not symbol names or just maxima.
check_packaged_stack() (
    local linked=$1 packaged=$2 checker
    checker="$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../kernel/probe/check-stack.sh"
    "$checker" 2048 "$packaged" || return 1
    local expected actual
    expected=$(llvm-readelf --stack-sizes "$linked" |
        awk '$1 ~ /^[0-9]+$/ {print $1}' | LC_ALL=C sort -n) || return 1
    actual=$(llvm-readelf --stack-sizes "$packaged" |
        awk '$1 ~ /^[0-9]+$/ {print $1}' | LC_ALL=C sort -n) || return 1
    [[ -n "$expected" && "$actual" == "$expected" ]] ||
        fail 'packaged module frame inventory differs from linked Kbuild ELF'
    printf 'Packaged frame inventory matches linked ELF: %s entries, SHA256 %s\n' \
        "$(printf '%s\n' "$actual" | wc -l)" "$(printf '%s\n' "$actual" | sha256sum | cut -d' ' -f1)"
)

# Reproduce the actual selected package's stripping policy, with its own
# cross-toolchain and Kconfig. A copied build ID alone does not establish
# that the remaining ELF bytes originated from Kbuild.
replay_package_stripping() (
    local tree=$1 package_dir=$2 original=$3 packaged=$4 relative=$5 scratch=$6 log=$7
    local replay
    replay=$(mktemp -d "$scratch/rstrip-replay.XXXXXXXX")
    trap 'rm -rf -- "$replay"' EXIT
    mkdir -p "$replay/payload/$(dirname "$relative")"
    cp -p "$original" "$replay/payload/$relative"
    cat > "$replay/verify.mk" <<'MAKE'
.PHONY: verify-kbuild-packaging
verify-kbuild-packaging:
	$(RSTRIP) "$(VERIFY_DIR)"
MAKE
    make -C "$package_dir" "TOPDIR=$tree" -f Makefile -f "$replay/verify.mk" \
        "VERIFY_DIR=$replay/payload" V=s verify-kbuild-packaging > "$log" 2>&1 ||
        fail 'could not replay actual package stripping'
    cmp -s "$replay/payload/$relative" "$packaged"
)

check_kbuild_packaging() (
    local tree=$1 original=$2 packaged=$3 scratch=$4
    replay_package_stripping "$tree" "$tree/package/kernel/wireless-redox" \
        "$original" "$packaged" "${original##*/}" "$scratch" "$scratch/kbuild-rstrip.log" ||
        fail 'packaged module differs from actual stripped Kbuild module'
)

# Retain durable root evidence without keeping extracted APKs or root
# copies. The root inventory includes its installed database/trust anchor;
# only original external archive/key paths belong in the durable manifest.
persist_package_root_receipt() (
    local root=$1 work=$2 evidence=$3 report=$4 scripts
    scripts=$(dirname "$(realpath "${BASH_SOURCE[0]}")")
    "$scripts/wave7-package-tool.sh" "$work" wave7-root-inventory \
        --verify-report "$root" "$report" || return 1
    sha256sum -c "$work/installed-archives.sha256" || return 1
    cat "$work/installed-package-files.sha256" > "$evidence/installed-package-files.sha256" || return 1
    head -n1 "$work/image-keys.sha256" >> "$evidence/installed-package-files.sha256" || return 1
    sha256sum -c "$evidence/installed-package-files.sha256" || return 1
    cp "$work/"{installed-identities,selected-packages,kernel-payload.expected,boot-policy-source.tree,root-replay.log} "$evidence/"
)

main() (
    if (( $# != 11 )); then
        echo "usage: $0 OPENWRT KERNEL APK DFS_APK REBUILD_RECEIPT IMAGE_ROOT SOURCE_ARCHIVE SOURCE_REV MODULE LAYOUT NEW_EVIDENCE_DIR" >&2
        exit 2
    fi
    tree=$(realpath -e "$1")
    kernel=$(realpath -e "$2")
    package=$(realpath -e "$3")
    dfs_apk=$(realpath -e "$4")
    receipt=$(realpath -e "$5")
    root=$(realpath -e "$6")
    archive=$(realpath -e "$7")
    source_revision=$8
    module=$9
    layout=${10}
    mkdir -m 700 -- "${11}" || fail 'new production package evidence directory required'
    evidence=$(realpath -e "${11}")
    printf '%s\n' incomplete > "$evidence/status"
    repo=$(git -C "$(dirname "$(realpath "$0")")" rev-parse --show-toplevel)
    package_name=kmod-wireless-redox-ath12k
    config="$tree/.config"
    recipe="$tree/package/kernel/wireless-redox/Makefile"
    source_pin="$tree/package/kernel/wireless-redox/source.mk"
    inventory="$tree/tmp/.packageinfo"
    apk="$tree/staging_dir/host/bin/apk"
    boot="$tree/target/linux/qualcommbe/ipq53xx/base-files/lib/functions/wave7-native-radio.sh"
    audit="$tree/scripts/wave7/host/wmi-transport-lifetime/audit-kernel-module-closure.py"
    image_base=$(dirname "$kernel")
    normal_debug="$image_base/vmlinux.debug"
    normal_kernel="$image_base/vmlinux"
    ram_debug="$image_base/vmlinux-initramfs.debug"
    ram_kernel="$image_base/vmlinux-initramfs"
    check_published_source "$repo" "$source_revision"
    [[ "$module" =~ ^wireless_[a-zA-Z0-9_]+$ && "$module" != *_test && "$module" != *_probe ]] ||
        fail 'concrete normalized production module name required'
    [[ "$layout" == group || "$layout" == separate ]] || fail 'group or separate layout required'
    [[ "$root" != / && -f "$root/etc/openwrt_release" ]] || fail 'extracted OpenWrt image root required'
    test -x "$apk" && test -f "$boot" && test -f "$audit"
    selected_profile "$config" "$package_name"
    rg -Fxq CONFIG_RUST=y "$kernel/.config"
    check_kernel_frame_gate "$kernel/.config"
    check_kernel_crypto "$kernel/.config"
    rg -Fxq 'CONFIG_FILE_LOCKING=y' "$kernel/.config" || fail 'DFS journal requires file locking'
    "$tree/scripts/wave7/host/check-native-regdb-kernel.sh" "$kernel"
    reject_match '^CONFIG_(CFG80211|MAC80211)=[ym]$' "$kernel/.config"
    test -s "$kernel/Module.symvers"
    test -s "$kernel/.vermagic"
    abi=$(cat "$kernel/.vermagic")
    [[ "$abi" =~ ^[0-9a-f]{32}$ ]] || fail 'missing exact OpenWrt kernel ABI'
    release=$(cat "$kernel/include/config/kernel.release")
    [[ "$release" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail 'invalid kernel release'

    # Require the actual clean-build receipts from the OpenWrt helper,
    # including source inputs, original APK and both independent outputs.
    "$tree/scripts/wave7/host/rebuild-package.sh" verify \
        "$tree" "$(dirname "$recipe")" "$package" "$receipt"
    rg -Fxq "WIRELESS_REDOX_SOURCE_VERSION:=$source_revision" "$source_pin"
    test "${archive##*/}" = "wireless-redox-$source_revision.tar.gz"
    archive_hash=$(sha256sum "$archive")
    rg -Fxq "WIRELESS_REDOX_SOURCE_HASH:=${archive_hash%% *}" "$source_pin"
    vendor=$(dfs_vendor_archive "$tree")
    git -C "$repo" cat-file -e "$source_revision:kernel/production/ath12k/Kbuild"
    git -C "$repo" cat-file -e "$source_revision:kernel/production/ath12k/module.rs"
    work=$(mktemp -d "$evidence/work.XXXXXXXX")
    trap 'rm -rf -- "$work"' EXIT
    trap 'exit 1' HUP INT TERM
    check_clean_tree "$tree"
    owrt_revision=$(git -C "$tree" rev-parse HEAD)
    band=$("$tree/scripts/wave7/stage-firmware.sh" selected-band "$config")
    normal_dtb="$image_base/image-ipq5332-acer-wave7-native-$band.dtb"
    ram_dtb="$image_base/image-ipq5332-acer-wave7-native-$band-initramfs.dtb"
    sha256sum "$config" "$kernel/.config" "$kernel/Module.symvers" \
        "$normal_debug" "$normal_kernel" "$ram_debug" "$ram_kernel" "$normal_dtb" "$ram_dtb" \
        "$tree/public-key.pem" "$tree/staging_dir/packages/qualcommbe/packages.adb" \
        "$kernel/include/config/kernel.release" \
        "$kernel/.vermagic" "$recipe" "$source_pin" "$inventory" "$archive" "$vendor" "$package" "$dfs_apk" "$receipt/image.apk" "$receipt/first.apk" "$receipt/second.apk" \
        "$receipt/openwrt-revision" "$receipt/source-inputs.sha256" "$receipt/apk.sha256" \
        "$receipt/first.clean.log" "$receipt/first.compile.log" "$receipt/second.clean.log" "$receipt/second.compile.log" > "$work/inputs.sha256"
    check_image_dtb_replay "$tree" "$kernel" "$work" "$normal_dtb" "$ram_dtb"
    uv run --offline --no-project python -B "$tree/scripts/wave7/host/verify-wave7-native-rf.py" \
        "$band" "$normal_dtb" "$ram_dtb"
    check_source_archive "$repo" "$tree" "$archive" "$source_revision" "$work" \
        "$image_base/wireless-redox-$source_revision" "$module"
    check_image_package_authenticity "$tree" "$root" "$work" "$release" "$abi" "$package" "$dfs_apk"
    check_image_root_replay "$tree" "$root" "$work" "$work/root-replay.json"
    check_image_source_revision "$tree" "$owrt_revision" "$root"
    check_boot_policy_source "$tree" "$owrt_revision" "$root" "$work"
    check_wireless_script_package_sources "$tree" "$tree" "$root" \
        "$tree/staging_dir/packages/qualcommbe" "$work/image-keys" "$work" \
        "$evidence/wireless-script-source.json"
    "$tree/scripts/wave7/host/verify-wave7-apk-signatures.sh" "$tree" "$root" "$work" \
        "$receipt/image.apk" "$receipt/first.apk" "$receipt/second.apk"
    regdb_version=$(inventory_field wireless-regdb Version "$inventory")
    regdb_apk="$tree/staging_dir/packages/qualcommbe/wireless-regdb-$regdb_version.apk"
    "$tree/scripts/wave7/host/verify-wave7-regdb.sh" "$tree" "$kernel" "$regdb_apk" "$root" "$work"

    arch=$(sed -n 's/^CONFIG_TARGET_ARCH_PACKAGES="\(.*\)"$/\1/p' "$config")
    test -n "$arch"
    # apk-tools 3.0.5 default output is ADBd (default-level DEFLATE).
    test "$(head -c 4 "$package")" = ADBd || fail "unexpected production APK compression format"
    "$apk" adbdump "$package" > "$work/metadata"
    test "$(apk_field name "$work/metadata")" = "$package_name"
    test "$(apk_field arch "$work/metadata")" = "$arch"
    test "$(apk_field license "$work/metadata")" = GPL-2.0-only
    version=$(apk_field version "$work/metadata")
    expected=$(inventory_field "$package_name" Version "$inventory")
    expected=${expected//<LINUX_VERSION>/$release}
    test "$version" = "$expected" || fail 'APK version differs from resolved package inventory'
    expected_archive=$(inventory_field "$package_name" Source "$inventory")
    test "$expected_archive" = "${archive##*/}"
    size=$(apk_field installed-size "$work/metadata")
    [[ "$size" =~ ^[1-9][0-9]*$ ]]
    apk_list depends "$work/metadata" > "$work/depends"
    apk_list provides "$work/metadata" > "$work/provides"
    awk -v prefix="kernel=$release~$abi-r" '
        index($0,prefix)==1 && substr($0,length(prefix)+1) ~ /^[0-9]+$/ { n++ }
        END { exit n!=1 }
    ' "$work/depends" || fail 'missing exact kernel package ABI'
    for legacy in cfg80211 mac80211 wireless-redox-qualification; do
        rg -Fxq "!kmod-$legacy" "$work/depends" || fail "missing ABI conflict: $legacy"
    done
    reject_match '^kmod-(ath12k|ath|cfg80211|mac80211|qcom-qmi-helpers|wireless-redox-qualification)([-0-9=~<>]|$)' "$work/depends"
    for dependency in qrtr-smd qrtr-mhi crypto-cmac qcom-ppe; do
        rg -q "^kmod-$dependency([=~<>]|$)" "$work/depends" || fail "missing explicit $dependency dependency"
    done
    rg -q '^wireless-regdb([-=~<>]|$)' "$work/depends" || fail 'missing signed regulatory database dependency'
    rg -q '^wireless-dfs-store([-=~<>]|$)' "$work/depends" || fail 'missing durable DFS store dependency'
    reject_match '^kmod-(ath12k|ath|cfg80211|mac80211|wireless-redox-qualification)([-0-9=~<>]|$)' "$work/provides"

    mkdir "$work/files"
    "$apk" --allow-untrusted extract --destination "$work/files" --no-chown "$package"
    mapfile -t modules < <(find "$work/files" -name '*.ko*' -print)
    test "${#modules[@]}" -eq 1 || fail 'production APK must own exactly one composite'
    binary="$work/files/lib/modules/$release/$module.ko"
    test "${modules[0]}" = "$binary" && test -f "$binary" && test ! -L "$binary"
    test "$size" -ge "$(stat -c %s "$binary")"
    test "$(modinfo -F name "$binary")" = "$module"
    check_kbuild_module "$image_base/wireless-redox-$source_revision/kernel/production/ath12k" "$module" "$binary" "$work"
    check_kbuild_packaging "$tree" "$image_base/wireless-redox-$source_revision/kernel/production/ath12k/$module.ko" "$binary" "$work"
    check_kbuild_stack "$image_base/wireless-redox-$source_revision/kernel/production/ath12k" "$module" > "$work/stack.log"
    check_packaged_stack "$image_base/wireless-redox-$source_revision/kernel/production/ath12k/$module.ko" \
        "$binary" > "$work/packaged-stack.log"
    llvm-readelf -h "$binary" > "$work/elf"
    rg -q 'Machine:[[:space:]]+AArch64' "$work/elf"
    modinfo -F alias "$binary" > "$work/aliases"
    for compatible in ipq5332 qcn6432; do
        rg -q "^of:.*Cqcom,$compatible-wifi(\\*|$)" "$work/aliases" ||
            fail "missing platform device table alias: $compatible"
    done
    llvm-nm --undefined-only "$binary" > "$work/undefined"
    rg -q ' U verify_pkcs7_signature$' "$work/undefined" || fail 'native composite does not import kernel signature verifier'
    reject_match ' U (cfg80211_|ieee80211_|wiphy_|__[us]?(div|mod)(ti3|modti4)|__multi3|__muloti4)' "$work/undefined"
    IFS= read -r witness < "$kernel/modules.order"
    [[ "$witness" == *.o && "$witness" != /* && "$witness" != *..* ]]
    vermagic=$(modinfo -F vermagic "$kernel/${witness%.o}.ko")
    test "$(modinfo -F vermagic "$binary")" = "$vermagic"

    check_policy "$boot" "$work/files" "$module" "$layout"
    check_policy "$boot" "$root" "$module" "$layout"
    "$tree/scripts/wave7/verify-native-radio-image.sh" "$root"
    check_dynamic_providers "$kernel/.config" "$root" "$release"
    installed="$root/lib/modules/$release/$module.ko"
    test -f "$installed" && test ! -L "$installed"
    cmp -s "$binary" "$installed" || fail 'image module differs from qualified APK'
    cmp -s "$work/files/etc/wave7/native-radio-policy" "$root/etc/wave7/native-radio-policy"
    for rf_band in 5g 6g; do
        rf_manifest="etc/wave7/native-radio-firmware-$rf_band.sha256"
        test -f "$work/files/$rf_manifest" && test ! -L "$work/files/$rf_manifest"
        "$tree/scripts/wave7/stage-firmware.sh" manifest "$rf_band" > "$work/expected-rf"
        cmp -s "$work/expected-rf" "$work/files/$rf_manifest" || fail "APK RF pin mismatch: $rf_band"
        cmp -s "$work/files/$rf_manifest" "$root/$rf_manifest" || fail "image RF pin mismatch: $rf_band"
    done
    # Verify the real package database, not just files staged into a root.
    installed_pkg() {
        "$apk" --root "$root" --arch "$arch" --no-cache --network=no --logfile=no \
            --repositories-file /dev/null info -e "$1" >/dev/null
    }
    installed_pkg "$package_name=$version" || fail 'production APK version absent from image'
    check_selected_packages "$config" "$inventory" "$apk" "$root" "$work"
    # The daemon and kernel transport must come from the same source
    # revision, and the live journal must not be a package-owned file.
    "$apk" adbdump "$dfs_apk" > "$work/dfs.metadata"
    test "$(apk_field name "$work/dfs.metadata")" = wireless-dfs-store
    dfs_version=$(apk_field version "$work/dfs.metadata")
    test "$dfs_version" = "$(inventory_field wireless-dfs-store Version "$inventory")" ||
        fail 'DFS APK version differs from resolved package inventory'
    # Packaging-only releases may advance independently; source must agree.
    [[ "${version%-r*}" == "$release.${dfs_version%-r*}" ]] ||
        fail 'DFS daemon source version differs from kernel package'
    test "$(apk_field arch "$work/dfs.metadata")" = "$arch"
    installed_pkg "wireless-dfs-store=$dfs_version" || fail 'DFS daemon version absent from image'
    mkdir "$work/dfs"
    "$apk" --allow-untrusted extract --destination "$work/dfs" --no-chown "$dfs_apk"
    for journal in etc/wireless-redox-dfs overlay/persistent; do
        test ! -e "$work/dfs/$journal" && test ! -L "$work/dfs/$journal"
        test ! -e "$root/$journal" && test ! -L "$root/$journal"
    done
    installed_pkg "fstools=$(inventory_field fstools Version "$inventory")" ||
        fail 'image lacks resolved persistent-overlay reset implementation'
    # Verify the actual installed BusyBox applet, not merely the hidden
    # package-default Kconfig flag used to select it.
    loader="$root/lib/ld-musl-aarch64.so.1"
    busybox="$root/bin/busybox"
    test -x "$loader" && test -x "$busybox"
    for format in '%u:%a' '%d'; do
        actual=$(qemu-aarch64 -L "$root" "$loader" \
            --library-path "$root/lib:$root/usr/lib" "$busybox" stat -c "$format" "$root/etc/openwrt_release")
        test "$actual" = "$(stat -c "$format" "$root/etc/openwrt_release")" ||
            fail "image BusyBox stat format unavailable: $format"
    done
    for path in usr/sbin/wireless-dfs-store etc/init.d/wireless-dfs-store etc/hotplug.d/misc/90-wireless-dfs-store; do
        test -f "$work/dfs/$path" && test ! -L "$work/dfs/$path"
        test -f "$root/$path" && test ! -L "$root/$path"
        cmp -s "$work/dfs/$path" "$root/$path" || fail "image DFS package differs: $path"
    done
    check_dfs_package_source "$tree" "$kernel" "$work/pinned/wireless-redox-$source_revision" "$work" \
        "$work/dfs/usr/sbin/wireless-dfs-store"
    llvm-readelf -h "$work/dfs/usr/sbin/wireless-dfs-store" > "$work/dfs.elf"
    rg -q 'Machine:[[:space:]]+AArch64' "$work/dfs.elf"
    for pkg in iw wifi-scripts wireless-regdb wpad-basic-mbedtls hostapd-common \
        ucode-mod-nl80211 ucode-mod-rtnl ucode-mod-ubus kmod-qrtr kmod-qrtr-smd \
        kmod-qrtr-mhi kmod-mhi-bus kmod-crypto-cmac kmod-qcom-ppe; do
        installed_pkg "$pkg" || fail "image missing $pkg"
    done
    for pkg in kmod-ath12k kmod-ath kmod-cfg80211 kmod-mac80211 \
        kmod-qcom-qmi-helpers kmod-wireless-redox-qualification; do
        if installed_pkg "$pkg"; then fail "competing installed package $pkg"; fi
    done
    # The complete extracted image, not just the composite, must admit
    # the exact kernel loader's import, namespace and GPL policy.
    uv run --offline --no-project python -B "$audit" \
        --candidate "$root/lib/modules" --kernel-symvers "$kernel/Module.symvers" \
        --linked-image "$normal_debug" "$normal_kernel" \
        --linked-image "$ram_debug" "$ram_kernel" \
        --nm llvm-nm --kernel "$release" --vermagic "$vermagic" \
        --require-module "$module.ko" > "$work/closure.json"
    check_module_package_dependencies "$apk" "$tree/staging_dir/packages/qualcommbe" \
        "$work/image-keys" "$work" "$arch" "$work/closure.json" "$evidence/module-package-dependencies.json"
    check_image_userspace "$apk" "$root" "$tree/staging_dir/packages/qualcommbe" \
        "$work/image-keys" "$work" "$arch" "$evidence"
    band=$("$tree/scripts/wave7/stage-firmware.sh" selected-band "$config")
    "$tree/scripts/wave7/stage-firmware.sh" verify-root "$root" "$band"

    cat "$work/metadata" "$work/elf" "$work/closure.json" "$work/root-replay.json"
    modinfo "$binary"
    llvm-size "$binary"
    stat -c '%s bytes %n' "$package" "$binary"
    printf "APK compression: ADBd (DEFLATE default level)\n"
    sha256sum "$binary" "$installed" "$root/etc/wave7/native-radio-policy"
    "$(dirname "$(realpath "$0")")/wave7-package-tool.sh" "$work" wave7-root-inventory \
        --verify-report "$root" "$work/root-replay.json"
    check_prepared_source "$tree" "$work/pinned/wireless-redox-$source_revision" \
        "$image_base/wireless-redox-$source_revision" "$module" "$work"
    check_dfs_prepared "$tree" "$work/pinned/wireless-redox-$source_revision" "$work"
    sha256sum -c "$work/inputs.sha256"
    sha256sum -c "$work/installed-archives.sha256"
    test "$(git -C "$tree" rev-parse HEAD)" = "$owrt_revision"
    check_clean_tree "$tree"
    check_published_source "$repo" "$source_revision"
    persist_package_root_receipt "$root" "$work" "$evidence" "$work/root-replay.json"
    cp "$work/"{inputs.sha256,root-replay.json,closure.json,metadata,elf,dtb-replay.log,kbuild-rstrip.log,stack.log,packaged-stack.log,dfs-inputs.sha256,dfs-source.log,dfs-rstrip.log,dfs-build-paths.txt,dfs-cargo-metadata.json} "$evidence/"
    printf '%s\n' "$owrt_revision" > "$evidence/openwrt-revision"
    printf '%s\n' "$source_revision" > "$evidence/wireless-revision"
    printf '%s %s\n' "$module" "$layout" > "$evidence/module-policy"
    printf '%s\n' verified-production-package-root > "$evidence/status"
    printf 'OpenWrt %s; wireless-redox %s; policy %s %s\n' \
        "$owrt_revision" "$source_revision" "$module" "$layout"
    echo 'WAVE7 PRODUCTION APK AND IMAGE ROOT PASS (no physical radio test)'
)

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then main "$@"; fi
