#!/bin/bash

if [ -z "$SSL" ]; then
        echo '$SSL not set, use default openssl' >&2
        exit 0
fi

case "$SSL" in
openssl-*)
	# Remove prefix and suffix
	version="${SSL#openssl-}"
	version="${version%.tar.gz}"
	case "$version" in
		0.9.*|1.0.0*|1.0.1*|1.0.2*|1.1.1*)
			converted="${version//./_}"
			SSLURL=https://github.com/openssl/openssl/releases/download/OpenSSL_$converted/$SSL.tar.gz
			;;
		*)
			SSLURL=https://github.com/openssl/openssl/releases/download/$SSL/$SSL.tar.gz
			;;
	esac
        ;;
libressl-*)
        SSLURL=https://ftp.openbsd.org/pub/OpenBSD/LibreSSL/$SSL.tar.gz
        LIBRESSL=$SSL
        ;;
tongsuo-*)
        # Tongsuo is a 国密 (SM2/SM3/SM4) enhanced fork of OpenSSL 3.x.  Its
        # GitHub releases only carry .asc signatures, so the sources come from
        # the tag archive -- which unpacks into Tongsuo-<version>/ rather than
        # $SSL/, hence SRCDIR.  Configured exactly like openssl-3.x below.
        version="${SSL#tongsuo-}"
        SSLURL=https://github.com/Tongsuo-Project/Tongsuo/archive/refs/tags/$version.tar.gz
        SRCDIR=Tongsuo-$version
        ;;
*)
        echo $SSL where to download?
        exit 1
        ;;
esac

if [ ! -d "$HOME/opt/$SSL" ]; then
	echo "Downloading... $SSLURL"
        # -O keeps the local name independent of the URL layout: the Tongsuo
        # archive is named 8.5.0.tar.gz upstream but stored as $SSL.tar.gz.
        wget -O "$SSL.tar.gz" "$SSLURL" || exit 1
        tar -xzf "$SSL.tar.gz" || exit 1
        cd "${SRCDIR:-$SSL}" || exit 1
        export OPENSSL_DIR=$HOME/.usr
        if [ "$RUNNER_OS" == "Linux" ]; then
                case "$SSL" in
                openssl-1.0*)
                        FLAGS=shared
                        ;;
                *)
                        FLAGS=no-shared
                esac
                ./config no-zlib no-tests $FLAGS --prefix="$OPENSSL_DIR" || exit 1
        fi
        if [ "$RUNNER_OS" == "macOS" ]; then
                if [ -z "$LIBRESSL" ]; then
                        ./Configure no-zlib darwin64-x86_64-cc no-tests no-shared --prefix="$OPENSSL_DIR" || exit 1
                else
                        ./config no-zlib no-tests no-shared --prefix="$OPENSSL_DIR" || exit 1
                fi
        fi
        make && make install_sw || {
                rm -rf "$OPENSSL_DIR"
                exit 1
        }
        cd ..
fi

# vim: ts=8 sw=8 noet tw=79 fen fdm=marker
