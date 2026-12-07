"""Desired configuration and user-facing contract methods for WDTT."""
from __future__ import annotations

import secrets
from pathlib import Path

from hydra.core.state_models import User
from hydra.plugins.base import ConfigFragment
from hydra.plugins.context import PluginStateAccess


class WdttConfigurationMixin:
    def configure(self, state: PluginStateAccess) -> ConfigFragment:
        ps = state.protocols.get(self.meta.name)
        cfg = ps.config if ps else {}
        dtls_port = cfg.get('dtls_port', self._wdtt_env().default_dtls_port)
        wg_port = cfg.get('wg_port', self._wdtt_env().default_wg_port)
        existing_data = {}
        if self._wdtt_env().passwords_file.exists():
            try:
                existing_data = self._wdtt_env().json_module.loads(self._wdtt_env().passwords_file.read_text())
            except Exception:
                pass
        main_password = (
            str(cfg.get('main_password') or '').strip()
            or str(existing_data.get('main_password') or '').strip()
            or str(self._wdtt_env().system_password or '').strip()
            or secrets.token_urlsafe(16)
        )
        admin_id = cfg.get('admin_id', existing_data.get('admin_id', ''))
        bot_token = cfg.get('bot_token', existing_data.get('bot_token', ''))
        passwords = existing_data.get('passwords', {})
        devices = existing_data.get('devices', {})
        self._pending_cfg = {'dtls_port': dtls_port, 'wg_port': wg_port, 'main_password': main_password, 'admin_id': admin_id, 'bot_token': bot_token, 'passwords': passwords, 'devices': devices}
        return ConfigFragment(nft_tproxy_ifaces=[self._wdtt_env().wg_interface])

    def snapshot(self, state: PluginStateAccess):
        env = self._wdtt_env()
        sysctl = Path('/etc/sysctl.d/99-wdtt.conf')
        prev_port = None
        if env.config_file.exists():
            try:
                prev_port = int(env.json_module.loads(env.config_file.read_text(encoding='utf-8')).get('dtls_port', env.default_dtls_port))
            except Exception:
                pass
        return {
            'passwords': env.passwords_file.read_bytes() if env.passwords_file.exists() else None,
            'config': env.config_file.read_bytes() if env.config_file.exists() else None,
            'service': env.service_file.read_bytes() if env.service_file.exists() else None,
            'sysctl': sysctl.read_bytes() if sysctl.exists() else None,
            'dtls_port': prev_port,
            'running': env.host.run(['systemctl', 'is-active', env.service_name], capture_output=True, text=True).stdout.strip() == 'active',
        }

    def rollback(self, state: PluginStateAccess, snapshot) -> bool:
        previous = snapshot or {}
        env = self._wdtt_env()
        sysctl = Path('/etc/sysctl.d/99-wdtt.conf')
        new_port = None
        if env.config_file.exists():
            try:
                new_port = int(env.json_module.loads(env.config_file.read_text(encoding='utf-8')).get('dtls_port', env.default_dtls_port))
            except Exception:
                pass
        prev_port = previous.get('dtls_port')
        for key, path, mode in (
            ('passwords', env.passwords_file, 0o600),
            ('config', env.config_file, 0o600),
            ('service', env.service_file, 0o600),
            ('sysctl', sysctl, 0o644),
        ):
            content = previous.get(key)
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                env.host.atomic_write(path, content, mode=mode)
        if prev_port is None and new_port is not None:
            self._fw_close_udp(new_port)
            self._remove_masquerade()
        elif prev_port is not None and new_port is not None and int(prev_port) != int(new_port):
            self._fw_close_udp(int(new_port))
            self._fw_open_udp(int(prev_port))
        env.host.run(['systemctl', 'daemon-reload'], capture_output=True)
        if previous.get('running'):
            return env.host.run(['systemctl', 'restart', env.service_name], capture_output=True).returncode == 0
        if previous.get('service') is not None:
            return env.host.run(['systemctl', 'stop', env.service_name], capture_output=True).returncode == 0
        return True

    def apply(self, state: PluginStateAccess) -> bool:
        if not self._pending_cfg:
            return False
        env = self._wdtt_env()
        env.config_dir.mkdir(parents=True, exist_ok=True)
        dtls_port = self._pending_cfg['dtls_port']
        wg_port = self._pending_cfg['wg_port']
        main_password = self._pending_cfg['main_password']
        admin_id = self._pending_cfg['admin_id']
        bot_token = self._pending_cfg['bot_token']
        passwords = self._pending_cfg['passwords']
        devices = self._pending_cfg['devices']
        pw_data = {'main_password': main_password, 'admin_id': admin_id, 'bot_token': bot_token, 'passwords': passwords, 'devices': devices}
        env.passwords_file.write_text(env.json_module.dumps(pw_data, indent=2, ensure_ascii=False))
        env.passwords_file.chmod(384)
        cfg = {'dtls_port': dtls_port, 'wg_port': wg_port, 'wg_subnet': env.default_wg_subnet}
        env.config_file.write_text(env.json_module.dumps(cfg, indent=2))
        env.config_file.chmod(384)
        if self._install_service(dtls_port, wg_port, main_password, admin_id, bot_token) is False:
            return False
        if env.host.run(['sysctl', '-w', 'net.ipv4.ip_forward=1'], capture_output=True).returncode != 0:
            return False
        sysctl = Path('/etc/sysctl.d/99-wdtt.conf')
        sysctl.write_text('net.ipv4.ip_forward = 1\n')
        if self._fw_open_udp(dtls_port) is False:
            return False
        if self._add_masquerade() is False:
            return False
        if env.host.run(['systemctl', 'daemon-reload'], capture_output=True).returncode != 0:
            return False
        if env.host.run(['systemctl', 'reload-or-restart', env.service_name], capture_output=True).returncode != 0:
            return False
        env.time_module.sleep(2)
        return True

    def on_user_add(self, user: User, state: PluginStateAccess) -> None:
        pass

    def on_user_remove(self, user: User, state: PluginStateAccess) -> None:
        pass

    def on_user_block(self, user: User, state: PluginStateAccess) -> None:
        pass

    def generate_client_config(self, user: User, state: PluginStateAccess) -> str:
        return ''

    def client_link(self, user: User, state: PluginStateAccess) -> str:
        return ''
