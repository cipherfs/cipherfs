#!/bin/sh
set -eu

# Run inside the Rust container: verify the reference decryptor with Python only.
# Pinned wheels are checked against their SHA-256 and unpacked into the build cache.
BUILD_CACHE_DIRECTORY_PATH=${CARGO_TARGET_DIR:-/target}
case "$(uname -m)" in
  aarch64) WHEEL_ARCH=aarch64 ;;
  x86_64) WHEEL_ARCH=x86_64 ;;
  *) printf '%s\n' 'Unsupported Python wheel architecture' >&2; exit 1 ;;
esac
PYTHON_TAG=$(python3 -c 'import sys; print("cp%d%d" % sys.version_info[:2])')
if [ "$PYTHON_TAG" != cp313 ]; then
  printf '%s\n' "Pinned wheels need CPython 3.13, found $PYTHON_TAG" >&2
  exit 1
fi
# The cache name changes with the wheel set, so an older complete cache is
# never taken for this one.
PYTHON_SITE_DIRECTORY_PATH=$BUILD_CACHE_DIRECTORY_PATH/cipherfs-recover-python-2
if [ ! -f "$PYTHON_SITE_DIRECTORY_PATH/.complete" ]; then
  WHEEL_DOWNLOAD_DIRECTORY_PATH=$(mktemp -d)
  trap 'rm -rf "$WHEEL_DOWNLOAD_DIRECTORY_PATH"' EXIT HUP INT TERM
  # filename sha256 url, one wheel per line; the architecture column selects the line.
  awk -v arch="$WHEEL_ARCH" '$1 == arch || $1 == "any" { print $2, $3, $4 }' > "$WHEEL_DOWNLOAD_DIRECTORY_PATH/wheels.txt" <<'WHEELS'
aarch64 cryptography-50.0.2-cp311-abi3-manylinux_2_28_aarch64.whl f9f6143a8c75945eb960d9eb98905a441394abfa24afaae239d514ffb2586480 https://files.pythonhosted.org/packages/38/6b/61a3f8d8c5e1e49a6cddccafc4015cc1c0021360ab0acb4080e7a423644a/cryptography-50.0.2-cp311-abi3-manylinux_2_28_aarch64.whl
x86_64 cryptography-50.0.2-cp311-abi3-manylinux_2_28_x86_64.whl 4061c0079120205fb760c58acab6443e217307dcf05e3702cf970e0689972856 https://files.pythonhosted.org/packages/1a/f1/b474e930c4d910328780e3940da76f5aa5cbc48ce1fc14e44d239d9ea9db/cryptography-50.0.2-cp311-abi3-manylinux_2_28_x86_64.whl
aarch64 pynacl-1.6.2-cp38-abi3-manylinux_2_26_aarch64.manylinux_2_28_aarch64.whl 46065496ab748469cdd999246d17e301b2c24ae2fdf739132e580a0e94c94a87 https://files.pythonhosted.org/packages/68/f7/322f2f9915c4ef27d140101dd0ed26b479f7e6f5f183590fd32dfc48c4d3/pynacl-1.6.2-cp38-abi3-manylinux_2_26_aarch64.manylinux_2_28_aarch64.whl
x86_64 pynacl-1.6.2-cp38-abi3-manylinux_2_26_x86_64.manylinux_2_28_x86_64.whl 8a66d6fb6ae7661c58995f9c6435bda2b1e68b54b598a6a10247bfcdadac996c https://files.pythonhosted.org/packages/3e/d0/f301f83ac8dbe53442c5a43f6a39016f94f754d7a9815a875b65e218a307/pynacl-1.6.2-cp38-abi3-manylinux_2_26_x86_64.manylinux_2_28_x86_64.whl
any argon2_cffi-25.1.0-py3-none-any.whl fdc8b074db390fccb6eb4a3604ae7231f219aa669a2652e0f20e16ba513d5741 https://files.pythonhosted.org/packages/4f/d3/a8b22fa575b297cd6e3e3b0155c7e25db170edf1c74783d6a31a2490b8d9/argon2_cffi-25.1.0-py3-none-any.whl
aarch64 argon2_cffi_bindings-26.1.0-cp310-abi3-manylinux_2_26_aarch64.manylinux_2_28_aarch64.whl 78de2d65e0b9ea7ce9d1b1c3e87297b2d7305a02c266ee2a2d6910daddd7ee69 https://files.pythonhosted.org/packages/7e/e4/ad91d8297638aa2258aad4501c306aca99480dfe76ccd638173fa3702db9/argon2_cffi_bindings-26.1.0-cp310-abi3-manylinux_2_26_aarch64.manylinux_2_28_aarch64.whl
x86_64 argon2_cffi_bindings-26.1.0-cp310-abi3-manylinux_2_26_x86_64.manylinux_2_28_x86_64.whl 27f1821903e2ceadcb88ec2b45ef190897b7682449c772f4d9b53e42c520cf29 https://files.pythonhosted.org/packages/6f/86/5363df11b86d02cf3662208e7406496327649cc90eb365bf6f4e8a54a41f/argon2_cffi_bindings-26.1.0-cp310-abi3-manylinux_2_26_x86_64.manylinux_2_28_x86_64.whl
aarch64 cffi-2.1.1-cp313-cp313-manylinux2014_aarch64.manylinux_2_17_aarch64.whl f16c709686a78c727bbbf059f92b0bf41c6fc60deec706d2dc19f529175a6125 https://files.pythonhosted.org/packages/37/6f/3b5ce4c3b2192d250f04908f2bfd91ef34552ec8f7716a5d4abdb8d67bb2/cffi-2.1.1-cp313-cp313-manylinux2014_aarch64.manylinux_2_17_aarch64.whl
x86_64 cffi-2.1.1-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.whl a931079504ecc49efed7744c476a5c343a92fabf66dec2db95edb1b2fdc770e2 https://files.pythonhosted.org/packages/95/95/86342356ff5953b3fb06f7ef7c5bee212d45e770abc7218d451b9148313c/cffi-2.1.1-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.whl
any pycparser-3.11-py3-none-any.whl 51d5a8ba2be0bbe440b99d2112604c95bbbc3c2748a64260186c541e1729cd80 https://files.pythonhosted.org/packages/90/11/0e6f11117525ff0eec40ebac3d313376f102df93ca44ad9e893ee85e4f89/pycparser-3.11-py3-none-any.whl
aarch64 blake3-1.0.11-cp313-cp313-manylinux_2_17_aarch64.manylinux2014_aarch64.whl 78e3f110fa8acdd64d1989aa0ffca0de2b2b62f9654b24cb0596cc7b9b4ce85f https://files.pythonhosted.org/packages/f3/dc/1e379b3448468ebbc9ad4f9f8e9afeeb51fe4a4b171e36256b72b24f1d0e/blake3-1.0.11-cp313-cp313-manylinux_2_17_aarch64.manylinux2014_aarch64.whl
x86_64 blake3-1.0.11-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl dad7fc38101ec6fe0ff4ac1e4f89e0c20ee532d4c042a134b5fe83a2cb93bc2e https://files.pythonhosted.org/packages/ad/a2/ca8c8cd9333914ccb1f1acc3077231d253fd78c06ccc5bd89f6036674b3b/blake3-1.0.11-cp313-cp313-manylinux_2_17_x86_64.manylinux2014_x86_64.whl
aarch64 backports_zstd-1.9.0-cp313-cp313-manylinux2014_aarch64.manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl ce29c37de074b12122d983260b0eab49c306920e3c55da45bd91500480ee9572 https://files.pythonhosted.org/packages/fa/84/1a9c0033696c0c6ade4b02e35de15921499618382f9ada13ed7ff5bca5ce/backports_zstd-1.9.0-cp313-cp313-manylinux2014_aarch64.manylinux_2_17_aarch64.manylinux_2_28_aarch64.whl
x86_64 backports_zstd-1.9.0-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl 5a557737da63ece172a0d7265fda2818d2dfdb4f4764cf4ec996c6657f42da20 https://files.pythonhosted.org/packages/2e/cf/2e18f0f30d8507522544feb0a27e3b4ee45ad5a5ea9dcb1d6d397ee81d3a/backports_zstd-1.9.0-cp313-cp313-manylinux2014_x86_64.manylinux_2_17_x86_64.manylinux_2_28_x86_64.whl
WHEELS
  while read -r WHEEL_FILE_NAME WHEEL_SHA256 WHEEL_URL; do
    curl -fsSL "$WHEEL_URL" -o "$WHEEL_DOWNLOAD_DIRECTORY_PATH/$WHEEL_FILE_NAME"
    printf '%s  %s\n' "$WHEEL_SHA256" "$WHEEL_DOWNLOAD_DIRECTORY_PATH/$WHEEL_FILE_NAME" | sha256sum -c -
  done < "$WHEEL_DOWNLOAD_DIRECTORY_PATH/wheels.txt"
  PYTHON_STAGING_DIRECTORY_PATH=$(mktemp -d "$BUILD_CACHE_DIRECTORY_PATH/cipherfs-recover-python.XXXXXX")
  # A wheel is a zip archive; unpacking it is all installation needs here.
  python3 -c 'import sys, zipfile
for wheel in sys.argv[2:]:
    zipfile.ZipFile(wheel).extractall(sys.argv[1])' \
    "$PYTHON_STAGING_DIRECTORY_PATH" "$WHEEL_DOWNLOAD_DIRECTORY_PATH"/*.whl
  touch "$PYTHON_STAGING_DIRECTORY_PATH/.complete"
  rm -rf "$PYTHON_SITE_DIRECTORY_PATH"
  mv "$PYTHON_STAGING_DIRECTORY_PATH" "$PYTHON_SITE_DIRECTORY_PATH"
  rm -rf "$WHEEL_DOWNLOAD_DIRECTORY_PATH"
  trap - EXIT HUP INT TERM
fi
export PYTHONPATH="$PYTHON_SITE_DIRECTORY_PATH"
export PYTHONDONTWRITEBYTECODE=1
exec sh
