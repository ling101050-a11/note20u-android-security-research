#!/bin/bash
set -e
cd /root/n9860-kernel
gcc -Iinclude/uapi -Iinclude -Isecurity/selinux/include \
  scripts/selinux/genheaders/genheaders.c -o /root/genheaders-host
mkdir -p /root/n9860-out/security/selinux
/root/genheaders-host /root/n9860-out/security/selinux/flask.h /root/n9860-out/security/selinux/av_permissions.h
ls -l /root/n9860-out/security/selinux/flask.h /root/n9860-out/security/selinux/av_permissions.h
