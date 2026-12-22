# Normal-token Ed25519 JWT prototype

Классический baseline-прототип для сравнения с post-quantum split-token проектом.
Он выпускает обычный Ed25519/JWT-токен в HttpOnly-cookie и проверяет подпись и claims
без Valkey, ML-DSA, DPoP-proof и server-side lookup.

## Запуск

```sh
go run ./cmd/keygen
export ISSUER_TOKEN=<значение из вывода>
export JWT_ED25519_SEED=<значение из вывода>
go run ./cmd/server
```

Другой терминал:

```sh
export ISSUER_TOKEN=<тот же secret>
go run ./cmd/lab-client
```

Нагрузочный тест:

```sh
LOAD_RPS=500 LOAD_DURATION=5m LOAD_WORKERS=256 go run ./cmd/loadgen
```

Профиль намеренно stateless: CT-схема для доступа не используется, replay-защиты
и refresh-ротации нет. Для одинакового стенда сравнения используются те же RPS,
duration, VM resources, Go/OS/Valkey-конфигурация и генератор нагрузки.
