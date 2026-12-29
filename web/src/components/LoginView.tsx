import { useState } from "preact/hooks";
import { api, ApiError } from "../api";
import type { AuthState } from "../types";

interface LoginViewProps {
  setupRequired: boolean;
  totpEnabled: boolean;
  onSuccess: (auth: AuthState) => void;
}

export function LoginView({ setupRequired, totpEnabled, onSuccess }: LoginViewProps) {
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function handleSubmit(ev: Event) {
    ev.preventDefault();
    setError("");
    if (setupRequired && password !== confirmPassword) {
      setError("Пароли не совпадают");
      return;
    }
    setBusy(true);
    try {
      const endpoint = setupRequired ? "./api/auth/setup" : "./api/auth/login";
      const res = await api<AuthState>(endpoint, {
        method: "POST",
        body: setupRequired ? { password } : { password, code },
      });
      onSuccess({
        authenticated: true,
        setup_required: false,
        totp_enabled: totpEnabled,
        csrf_token: res.csrf_token,
      });
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Ошибка входа");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div class="login-shell">
      <div class="login-card">
        <div class="login-head">
          <div class="brand-word">
            <span class="brand-bar" />
            HYDRA
          </div>
          <span class="mono" style="font-size:11.5px;color:#989DA6">
            {setupRequired ? "ПЕРВИЧНАЯ НАСТРОЙКА" : "ВХОД В ПАНЕЛЬ"}
          </span>
        </div>
        <form class="login-body" onSubmit={handleSubmit}>
          {error && <div class="login-err">{error}</div>}
          <div class="field">
            <label for="login-pw">{setupRequired ? "Задайте пароль администратора" : "Пароль"}</label>
            <input
              id="login-pw"
              class="input"
              type="password"
              autoFocus
              required
              minLength={setupRequired ? 8 : 1}
              value={password}
              onInput={(e) => setPassword((e.target as HTMLInputElement).value)}
              placeholder={setupRequired ? "Минимум 8 символов" : "••••••••"}
            />
          </div>
          {setupRequired && (
            <div class="field">
              <label for="login-pw2">Повторите пароль</label>
              <input
                id="login-pw2"
                class="input"
                type="password"
                required
                value={confirmPassword}
                onInput={(e) => setConfirmPassword((e.target as HTMLInputElement).value)}
              />
            </div>
          )}
          {!setupRequired && totpEnabled && (
            <div class="field">
              <label for="login-totp">Код 2FA (TOTP)</label>
              <input
                id="login-totp"
                class="input num"
                type="text"
                inputMode="numeric"
                maxLength={6}
                required
                value={code}
                onInput={(e) => setCode((e.target as HTMLInputElement).value)}
                placeholder="000000"
              />
            </div>
          )}
          <button
            type="submit"
            class="btn btn-primary"
            style="width:100%;height:36px;margin-top:6px"
            disabled={busy}
          >
            {busy ? "Проверка..." : setupRequired ? "Создать и войти" : "Войти"}
          </button>
        </form>
      </div>
    </div>
  );
}
