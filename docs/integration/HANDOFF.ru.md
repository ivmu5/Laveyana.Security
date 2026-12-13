# Основа IPC-идентичности — передача интеграторам

**Статус: частичная реализация / NO-GO для доверенного production IPC.** Исходный master: `a72e3c132df92d081bb92ea88c2ba4d428ae329d`. Первый коммит идентичности: `00c6af3aaf8bf3f482fc6fdb66fdf0693bb30ce0`; коммит lifecycle доверия: `fcf39313ce70848697f51851db40c2c5df7655b8`; защита от наблюдаемого отката часов: `671c69f1c7bda227c658053447577f221d097e31`; экспериментальный TLS: `f83d441ecd8c8bc2ce756de0661af92994309553`. Версия `1.2610.0-alpha.3` сохранена; релиза, публикации NuGet и merge в master нет. Последний GitHub prerelease при проверке: `v1.2610.0-alpha.3`.

| Этап | Результат и ограничения |
| --- | --- |
| R01 | Изучены контракты ключей, нативная подпись, границы сборок и документы аудита; не полный независимый аудит. |
| R02 | Исправлено сохранение SPKI после проверки чужого буфера: теперь сначала создаётся собственная копия, затем проверяется она. Постоянное хранилище не исправлено; SA-03/04/08 OPEN. |
| R03 | Публичный P-256 ключ, SPKI fingerprint, проверка подписи. Нативный API сохранён. Постоянный жизненный цикл установки, атомарное создание, rotation/reset не реализованы. |
| R04 | Неизменяемый снимок, точное сравнение pin и ограниченный lifecycle доверия в памяти (явная регистрация, ротация, отзыв, проверка текущего pin, отказ при наблюдаемом откате часов). Нет постоянного авторитетного store, UI provisioning, постоянного отзыва или rollback-защиты trust root. |
| R05 | Экспериментальные SslStream options и проверки роли/pin реализованы; добавлен тест двунаправленного pipe в одном процессе, ещё не проверен для этой ревизии. Production заблокирован: нет принятого постоянного нативного TLS-провайдера и авторитетного trust store. |
| R06 | Добавлены NUnit-сценарии, локально не выполнены: SDK .NET отсутствует; необходим PR CI. Добавлены тесты mTLS с одноразовыми сертификатами, роли/pin и отказа при ошибках платформы. Реальные два процесса и аппаратные тесты не запускались. |

## Публичный API и границы

- `Laveyana.Security.Abstractions.Capabilities.P256PublicKey(ReadOnlySpan<byte> subjectPublicKeyInfo)`: канонический DER SPKI P-256, 1–512 байт, полный ввод. `FingerprintSha256` — SHA-256 от DER (64 lowercase hex). `ExportSubjectPublicKeyInfo()` — копия. `Matches(P256PublicKey?)` — сравнение байтов. `VerifySignature(ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)` — ECDSA SHA-256 IEEE P1363, 64 байта; неверная длина даёт false. Это не аутентификация или handshake.
- `NativeSigningKeyInfo.PublicKey` возвращает тот же неизменяемый объект; прежний конструктор, ProviderId, KeyId и экспорт SPKI сохранены. Нативный signer не имеет версионированного lifecycle.
- `Laveyana.Security.Identity.InstallationTrustBinding(string componentId, Guid installationId, KeyReference keyReference, P256PublicKey publicKey, DateTimeOffset notBefore, DateTimeOffset expiresAt, bool isRevoked)`. `MatchesPin(string?, Guid, KeyReference, P256PublicKey?, DateTimeOffset)` проверяет совпадение всех полей, включительное начало/исключительный конец и статус отзыва снимка. Не возвращает проверенную личность и не выдаёт права.
- Временная грамматика component ID: ASCII lowercase буквы/цифры, непустые сегменты через точку, 1–128 символов; при интеграции сверить с Registry. GUID установки отличается от GUID процесса. KeyReference — существующие ProviderId/KeyId/положительный long KeyVersion, канонические ToString/Parse. Не выводить версию из native KeyId. Новых зависимостей и wire-протокола нет.

## Lifecycle доверия в памяти (только тесты/пилоты)

`Laveyana.Security.Identity.VolatileInstallationTrustStore(int maximumKeyHistory = 4096, TimeProvider? clock = null)` изначально пуст; лимит истории 1–65536. Публичные методы:

- `TryRegister(InstallationTrustBinding binding, string confirmedFingerprint)`: только явно подтверждённая регистрация доверенным локальным вызывающим кодом; независимо подтверждённый lowercase fingerprint должен совпадать. Отклоняются отозванные, будущие/истёкшие записи и повторное использование установки, точного KeyReference или fingerprint.
- `TryRotate(KeyReference expectedReference, InstallationTrustBinding replacement, string confirmedFingerprint)`: атомарное сравнение текущего действительного ключа, та же установка/компонент/провайдер/логический ключ, строго возрастающая версия, новый подтверждённый публичный ключ. Не выполняет неявное восстановление.
- `TryRevoke(string componentId, Guid installationId, KeyReference expectedReference)`: идемпотентный отзыв точного текущего ключа даже после истечения срока и исчерпания лимита. История сохраняется на время жизни экземпляра.
- `MatchesCurrentPin(string? componentId, Guid installationId, KeyReference reference, P256PublicKey? publicKey)`: проверка текущего pin в момент вызова. False означает отказ, true не подтверждает владение ключом и не выдаёт права. Методы синхронизированы общей блокировкой экземпляра.

При наблюдаемом переводе часов назад проверка, регистрация и ротация отклоняются до достижения последнего наблюдавшегося времени. Отзыв не зависит от часов. Это не защищённый источник времени: история и watermark теряются при перезапуске. Автоматически восстанавливать доверие по данным удалённой стороны нельзя. Подтверждение обеспечивает доверенный локальный вызывающий код, а не само сравнение отпечатка. Нет DI-регистрации по умолчанию, постоянного провайдера, lease сессии, события или механизма инвалидирования. При исчерпании лимита — отказ, а не удаление истории. Для нативных неверсионированных ключей нужен отдельный проверенный адаптер. Новых зависимостей нет.

## Экспериментальный TLS-адаптер (только тесты/пилоты)

`Laveyana.Security.Identity.ExperimentalPinnedTlsPeer(VolatileInstallationTrustStore store, InstallationTrustBinding expectedPeer)` фиксирует ожидаемые компонент/установку/точный KeyReference и pin.

- `CreateClientOptions(X509Certificate2 localCertificate, string targetHost, X509Certificate2 trustedRoot)` создаёт SslClientAuthenticationOptions; нужны клиентский сертификат и ожидаемое имя сервера.
- `CreateServerOptions(X509Certificate2 localCertificate, X509Certificate2 trustedRoot)` создаёт SslServerAuthenticationOptions с обязательной аутентификацией клиента. Локальный сертификат должен иметь handle закрытого ключа и явную нужную роль.
- TLS 1.2/1.3, без renegotiation и resumption, с отдельно настроенным корнем CustomRootTrust. Отклоняются ошибки платформенной проверки цепочки/имени/отсутствия сертификата; обязателен актуальный pin. Проверяются явные basic constraints конечного сертификата, digital signature usage, ровно один EKU роли (клиент или сервер), срок действия и P-256. Нет собственного handshake или экспорта закрытого ключа.
- `MatchesCurrentServerCertificate(X509Certificate2?)` и `MatchesCurrentClientCertificate(X509Certificate2?)` повторно проверяют актуальность pin, роль и срок фактического аутентифицированного сертификата. Не проверяют сами по себе цепочку/имя/владение ключом; нельзя использовать сертификат из application payload для удостоверения личности. При false или ошибке вызывающий отклоняет запрос и закрывает сессию; уже выполняющиеся операции автоматически не отменяются.
- Offline тестовая политика явно отключает загрузку сертификатов и проверку их отзыва. Pin store обеспечивает только отзыв в памяти процесса. Это не production PKI. Вызывающий отвечает за доверенный корень, срок жизни сертификатов/options и транспорт, не ослабляет options и до диспетчеризации проверяет SslStream.IsAuthenticated/IsMutuallyAuthenticated/IsEncrypted. Нет автоматического provisioning, установки корня, сетевого слушателя или fallback.

Добавленный тест использует одноразовые сертификаты, реальный SslStream и двунаправленный named pipe **в одном процессе**. Проверяет взаимную аутентификацию, передачу данных и отказ после отзыва pin при повторной проверке. Это не приёмка аппаратных ключей, двух процессов или ACL pipe. Нативный TLS handle и production gates остаются открытыми.

## Threat model и интеграция

Привязка является данными до подтверждённого локального provisioning. Совпадение pin необходимо, но недостаточно для установления личности. Стандартный TLS должен подтвердить владение ключом и роли сертификатов; затем нужен актуальный авторитетный источник trust. Устаревший снимок нельзя использовать для авторизации запросов или сессий; отзыв и ротация требуют актуального состояния и инвалидирования сессий. Неизвестный/отозванный/истёкший ключ и недоступный trust store должны приводить к отказу. Без молчаливого TOFU, plaintext fallback, экспорта закрытых ключей или повторного использования ключей издателя.

Вредоносный процесс под тем же пользователем ОС может получить доступ к операциям нативного ключа; неэкспортируемость не означает изоляцию приложений. Приёмка TPM/Android Keystore/Apple Secure Enclave на физических устройствах не проведена. Наличие SignAsync не доказывает возможность получить X509Certificate2 с закрытым ключом, совместимым с SslStream.

IPC может независимо тестироваться с одноразовыми тестовыми сертификатами только в тестовом коде. Production остаётся закрытым до появления проверенного постоянного исполнителя ключей, авторитетного trust store/provisioning, TLS-адаптера, отзыва сессий и реальной двухпроцессной приёмки Windows. Не включать экспериментальные записи FileSystem для production. SA-03/SA-04/SA-08 OPEN; Phase 27 NO-GO.

## Проверки

Запустить структурные проверки, locked restore, Release build и NUnit Windows/Linux, native compile по существующим правилам CI. Фактические аппаратные и двухпроцессные TLS-тесты фиксировать отдельно. См. [ограничения](../audit/Laveyana.Security.KnownLimitations.ru.md) и [приёмку нативной подписи](../maui/NativeSigningDeviceAcceptance.ru.md).
