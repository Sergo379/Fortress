"""Loopback-only SFTP fixture; the profile and password are synthetic and disposable."""
import hashlib
import hmac
import json
import os
import pathlib
import secrets
import socket
import sys
import threading

import paramiko

workspace = pathlib.Path(sys.argv[1]).resolve(strict=True)
root = workspace / "sftp-root"
root.mkdir()
(root / "replicas").mkdir()
secret = secrets.token_urlsafe(36)
username = "fortress-fixture"


class Account(paramiko.ServerInterface):
    def __init__(self, transport):
        self.transport = transport

    def get_allowed_auths(self, _username):
        return "password"

    def check_auth_password(self, user, password):
        if user == username and hmac.compare_digest(password, secret):
            return paramiko.AUTH_SUCCESSFUL
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, _channel):
        return paramiko.OPEN_SUCCEEDED if kind == "session" else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class Upload(paramiko.SFTPHandle):
    def __init__(self, flags, transport, fault):
        super().__init__(flags)
        self.transport = transport
        self.fault = fault

    def write(self, offset, data):
        mode = self.fault.read_text(encoding="utf-8").strip() if self.fault.exists() else ""
        if mode == "drop":
            self.transport.close()
            return paramiko.SFTP_CONNECTION_LOST
        if mode == "full":
            return 14  # SSH_FX_NO_SPACE_ON_FILESYSTEM
        return super().write(offset, data)


class Files(paramiko.SFTPServerInterface):
    def __init__(self, server):
        super().__init__(server)
        self.transport = server.transport

    @staticmethod
    def path(remote):
        value = pathlib.PurePosixPath(remote)
        if not value.is_absolute() or ".." in value.parts or "\\" in remote or ":" in remote:
            raise PermissionError(remote)
        local = root.joinpath(*value.parts[1:]).resolve()
        if not local.is_relative_to(root):
            raise PermissionError(remote)
        return local

    def list_folder(self, path):
        items = []
        try:
            for child in self.path(path).iterdir():
                item = paramiko.SFTPAttributes.from_stat(child.stat())
                item.filename = child.name
                items.append(item)
            return items
        except OSError as error:
            return paramiko.SFTPServer.convert_errno(error.errno)

    def stat(self, path):
        try:
            return paramiko.SFTPAttributes.from_stat(self.path(path).stat())
        except OSError as error:
            return paramiko.SFTPServer.convert_errno(error.errno)

    lstat = stat

    def open(self, path, flags, _attrs):
        try:
            local = self.path(path)
            flags |= getattr(os, "O_BINARY", 0)
            parts = local.relative_to(root).parts
            handle = (
                Upload(flags, self.transport, workspace / f"fault-{parts[1]}")
                if len(parts) >= 4 and (flags & os.O_WRONLY)
                else paramiko.SFTPHandle(flags)
            )
            fd = os.open(local, flags, 0o600)
            if flags & os.O_RDWR:
                handle.readfile = handle.writefile = os.fdopen(fd, "r+b")
            elif flags & os.O_WRONLY:
                handle.writefile = os.fdopen(fd, "wb")
            else:
                handle.readfile = os.fdopen(fd, "rb")
            return handle
        except OSError as error:
            print(f"SFTP fixture open error {error.errno}, Windows {getattr(error, 'winerror', None)}", file=sys.stderr, flush=True)
            return paramiko.SFTPServer.convert_errno(error.errno)

    def mkdir(self, path, _attrs):
        try:
            self.path(path).mkdir(mode=0o700)
            return paramiko.SFTP_OK
        except OSError as error:
            return paramiko.SFTPServer.convert_errno(error.errno)

    def rename(self, old_path, new_path):
        try:
            old = self.path(old_path)
            new = self.path(new_path)
            os.link(old, new)
            old.unlink()
            return paramiko.SFTP_OK
        except OSError as error:
            return paramiko.SFTPServer.convert_errno(error.errno)

    def remove(self, remote):
        try:
            local = self.path(remote)
            if not local.name.endswith(".part"):
                return paramiko.SFTP_PERMISSION_DENIED
            local.unlink()
            return paramiko.SFTP_OK
        except OSError as error:
            return paramiko.SFTPServer.convert_errno(error.errno)


def serve(connection, host_key):
    # This standalone fixture has no external moduli database for SSH group exchange.
    with paramiko.Transport(connection, disabled_algorithms={
        "kex": ["diffie-hellman-group-exchange-sha256", "diffie-hellman-group-exchange-sha1"]
    }) as transport:
        transport.add_server_key(host_key)
        transport.set_subsystem_handler("sftp", paramiko.SFTPServer, Files)
        try:
            transport.start_server(server=Account(transport))
            while transport.is_active():
                threading.Event().wait(0.1)
        except (EOFError, OSError, paramiko.SSHException):
            pass


key = paramiko.RSAKey.generate(3072)
with socket.create_server(("127.0.0.1", 0)) as listener:
    profile = {
        "label": "Stage 8 loopback",
        "host": "127.0.0.1",
        "port": listener.getsockname()[1],
        "username": username,
        "directory": "/replicas",
        "host_key_sha256": hashlib.sha256(key.asbytes()).hexdigest(),
        "timeout_seconds": 4,
        "bytes_per_second": 0,
        "interval_seconds": 0,
        "retry_seconds": 5,
        "maximum_retry_seconds": 20,
    }
    with (workspace / "fixture.json").open("x", encoding="utf-8") as output:
        json.dump({"profile": profile, "password": secret}, output)
    print("SFTP_FIXTURE_READY", flush=True)
    while True:
        client, _ = listener.accept()
        threading.Thread(target=serve, args=(client, key), daemon=True).start()
