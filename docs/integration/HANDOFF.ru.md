# Основа IPC-идентичности — передача интеграторам

**Статус: частичная реализация / NO-GO для доверенного production IPC.** Исходный master: `a72e3c132df92d081bb92ea88c2ba4d428ae329d`. Коммит кода: `00c6af3aaf8bf3f482fc6fdb66fdf0693bb30ce0`. Версия `1.2610.0-alpha.3` сохранена; релиза, публикации NuGet и merge в master нет. Последний GitHub prerelease при проверке: `v1.2610.0-alpha.3`.

| Этап | Результат и ограничения |
| --- | --- |
| R01 | Изучены контракты ключей, нативная подпись, границы сборок и документы аудита; не полный независимый аудит. |
| R02 | Исправлено сохранение SPKI после проверки чужого буфера: теперь сначала создаётся собственная копия, затем проверяется она. Постоянное хранилище не исправлено; SA-03/04/08 OPEN. |
| R03 | Публичный P-256 ключ, SPKI fingerprint, проверка подписи. Нативный API сохранён. Постоянный жизненный цикл установки, атомарное создание, rotation/reset не реализованы. |
| R04 | Неизменяемый снимок привязки и точное сравнение pin. Нет доверенного store, provisioning, постоянного отзыва, политики часов или rollback-защиты trust root. |
| R05 | BLOCKED: нет адаптера SslStream, проверки ролей сертификатов и проверенного mTLS с неэкспортируемыми нативными ключами. |
| R06 | Добавлены NUnit-сценарии, локально не выполнены: SDK .NET отсутствует; необходим PR CI. Реальные два процесса и аппаратные тесты не запускались. |

## Публичный API и границы

- `Laveyana.Security.Abstractions.Capabilities.P256PublicKey(ReadOnlySpan<byte> subjectPublicKeyInfo)`: канонический DER SPKI P-256, 1–512 байт, полный ввод. `FingerprintSha256` — SHA-256 от DER (64 lowercase hex). `ExportSubjectPublicKeyInfo()` — копия. `Matches(P256PublicKey?)` — сравнение байтов. `VerifySignature(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)` — ECDSA SHA-256 IEEE P1363, 64 байта; неверная длина даёт false. Это не аутентификация или handshake.
- `NativeSigningKeyInfo.PublicKey` возвращает тот же неизменяемый объект; прежний конструктор, ProviderId, KeyId и экспорт SPKI сохранены. Нативный signer не имеет версионированного lifecycle.
- `Laveyana.Security.Identity.InstallationTrustBinding(string componentId, Guid installationId, KeyReference keyReference, P256PublicKey publicKey, DateTimeOffset notBefore, DateTimeOffset expiresAt, bool isRevoked)`. `MatchesPin(string?, Guid, KeyReference, P256PublicKey?, DateTimeOffset)` проверяет совпадение всех полей, включительное начало/исключительный конец и статус отзыва снимка. Не возвращает проверенную личность и не выдаёт права.
- Временная грамматика component ID: ASCII lowercase буквы/цифры, непустые сегменты через точку, 1–128 символов; при интеграции сверить с Registry. GUID установки отличается от GUID процесса. KeyReference — существующие ProviderId/KeyId/положительный long KeyVersion, канонические ToString/Parse. Не выводить версию из native KeyId. Новых зависимостей и wire-протокола нет.

## Threat model и интеграция

Привязка является данными до подтверждённого локального provisioning. Совпадение pin необходимо, но недостаточно для установления личности. Стандартный TLS должен подтвердить владение ключом и роли сертификатов; затем нужен актуальный авторитетный источник trust. Устаревший снимок нельзя использовать для авторизации запросов или сессий; отзыв и ротация требуют актуального состояния и инвалидирования сессий. Неизвестный/отозванный/истёкший ключ и недоступный trust store должны приводить к отказу. Без молчаливого TOFU, plaintext fallback, экспорта закрытых ключей или повторного использования ключей издателя.

Вредоносный процесс под тем же пользователем ОС может получить доступ к операциям нативного ключа; неэкспортируемость не означает изоляцию приложений. Приёмка TPM/Android Keystore/Apple Secure Enclave на физических устройствах не проведена. Наличие SignAsync не доказывает возможность получить X509Certificate2 с закрытым ключом, совместимым с SslStream.

IPC может независимо тестироваться с одноразовыми тестовыми сертификатами только в тестовом коде. Production остаётся закрытым до появления проверенного постоянного исполнителя ключей, авторитетного trust store/provisioning, TLS-адаптера, отзыва сессий и реальной двухпроцессной приёмки Windows. Не включать экспериментальные записи FileSystem для production. SA-03/SA-04/SA-08 OPEN; Phase 27 NO-GO.

## Проверки

Запустить структурные проверки, locked restore, Release build и NUnit Windows/Linux, native compile по существующим правилам CI. Фактические аппаратные и двухпроцессные TLS-тесты фиксировать отдельно. См. [ограничения](../audit/Laveyana.Security.KnownLimitations.ru.md) и [приёмку нативной подписи](../maui/NativeSigningDeviceAcceptance.ru.md).
