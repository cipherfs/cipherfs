#!/bin/sh
set -eu
mkdir -p /usr/local/apache2/var /usr/local/apache2/htdocs/dav/store-contract /usr/local/apache2/htdocs/dav/sync-contract
cp /fixture/test.users /usr/local/apache2/conf/webdav-users
chown daemon:daemon /usr/local/apache2/conf/webdav-users /usr/local/apache2/var /usr/local/apache2/htdocs/dav /usr/local/apache2/htdocs/dav/store-contract /usr/local/apache2/htdocs/dav/sync-contract
chmod 600 /usr/local/apache2/conf/webdav-users
for name in closure-api closure-web closure-c closure-go closure-python closure-recovery closure-cli closure-cancel; do
  mkdir -p "/usr/local/apache2/htdocs/dav/$name"
  chown daemon:daemon "/usr/local/apache2/htdocs/dav/$name"
done
exec /usr/local/apache2/bin/httpd -f /fixture/httpd.conf -DFOREGROUND
