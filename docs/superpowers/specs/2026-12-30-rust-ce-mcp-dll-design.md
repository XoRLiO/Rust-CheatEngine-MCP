# Дизайн-документ: Rust-CheatEngine-MCP (`rust_ce_mcp.dll`)

- **Дата:** 2026-12-30
- **Автор:** XoRLiO (`https://xorlio.net`)
- **Статус:** Чернетка (на перевірці перед плануванням реалізації)
- **Базова точка натхнення:** функціональне покриття Cheat Engine + Cheat Engine MCP Bridge v1.2.0, але **без вимоги зворотної сумісності** зі старими назвами чи форматами.
- **Контракт API:** чистий, сучасний, єдиний AI-First дизайн із нуля — без легасі-дублів, із максимально компактними JSON-схемами, єдиним форматом адрес (`"0x..."`), пагінацією (`offset`/`limit`/`total`/`returned`) та структурованими помилками (`error_code`/`hint`).

---

## 1. Намір і мета (Intent & Why)

Поточний міст (v1.2.0) складається з двох окремих процесів і двох мов: ~10.7k рядків Lua в CE + ~3.2k рядків Python (`uvicorn`, `FastMCP`, `pywin32`, `host_watchdog`) + Named Pipe між ними. Це створює три головні проблеми:
1. **Складне встановлення та залежності:** користувачу потрібен Python, `Setup-Python.ps1`, venv, пакети.
2. **Вузьке горлечко продуктивності:** важкі RE-операції (AOB-сканування, пошук вказівників, XRefs, RTTI, PE-парсинг, дампи структур) крутяться в однопотоковому Lua на головному потоці CE і передаються через подвійну JSON-серіалізацію по пайпу.
3. **Неповна підтримка ігрових рушіїв для AI:** AI-агентам бракує першокласних інструментів для Mono/Unity/.NET та Unreal Engine (UE4/UE5), через що вони змушені писати громіздкі одноразові Lua-скрипти.

**Мета проєкту:** створити **один самодостатній нативний `.dll` плагін для Cheat Engine на Rust (`rust_ce_mcp.dll`)** без жодних зовнішніх залежностей, який:
- піднімає швидкий MCP-сервер (Streamable HTTP + Legacy SSE) та вбудовану Web-панель керування прямо з процесу CE;
- гарантує максимальну стабільність (нуль крашів Cheat Engine і цільової гри);
- переносить усі **214 існуючих інструментів** із 10–100x прискоренням нативних операцій;
- додає повноцінну підтримку **Mono / Unity / .NET**, **нативного Unreal Engine (UE4/UE5)** та нові швидкі RE-інструменти для AI-агентів.

---

## 2. Цілі, Не-цілі та Анти-цілі

### Цілі (Goals)
- **Zero-dependency single DLL:** установка = покласти `rust_ce_mcp.dll` у `Cheat Engine\plugins\` та увімкнути плагін у налаштуваннях CE.
- **Zero-crash stability:** жодна помилка в інструменті, невалідна адреса, таймаут чи паніка Rust не повинні крашити Cheat Engine або залишати цільову гру завислою.
- **Максимальна швидкість:** усі ресурсоємні операції (читання пам'яті, PE, дизасемблер, AOB, XRefs, RTTI, pointer scan, UE4/UE5 reflection) виконуються нативно в Rust у фонових потоках без фрізів UI Cheat Engine.
- **AI-First оптимізація:** компактні JSON-схеми (мінімум токенів), пагінація, `batch_commands`, toolset-пресети (`minimal`, `reverse`, `unity`, `unreal`, `all`), чіткі `error_code` та `hint` для самовідновлення AI.
- **Повне покриття CE без легасі-баласту:** усі можливості CE (пам'ять, скан, аналіз, символи, структури, таблиці, дебагер, AutoAssemble, виконання, GUI, DBK/DBVM) + **Mono / Unity / .NET** + **нативний Unreal Engine 4/5** + **Персистентна база знань по кожній грі (`Game KB`)** + **нові високошвидкісні Rust RE-інструменти**.
- **Зручне керування:** просте меню в CE (`Start/Stop`, `Open Dashboard`, `Copy URL`) + сучасна вбудована Web-панель (`/ui`).

### Не-цілі (Non-Goals)
- **Persistent Mode** (переживання перезапуску CE): життєвий цикл MCP-сервера прив'язаний до Cheat Engine. Закрили CE — сервер зупинився.
- **Окремий `.exe` для UI або `stdio`-адаптера** у базовій версії: достатньо Streamable HTTP та SSE напряму з `.dll`.
- **Підтримка сторонніх зовнішніх плагінів** типу `GHUETool.dll` (UE-підтримка реалізується нативно всередині нашої `.dll`).
- **32-бітна версія CE (`cheatengine-i386.exe`)** на першому етапі: таргет — стандартний 64-бітний `cheatengine-x86_64.exe` (який при цьому вміє працювати як із 64-бітними, так і з 32-бітними цільовими іграми).

### Анти-цілі (Anti-Goals — що вважатиметься провалом)
- Краш CE при завантаженні/вивантаженні DLL, перезавантаженні таблиці або помилці в Lua/FFI.
- Зависання цільової гри на брейкпоінті через помилку або таймаут MCP-клієнта.
- Фрізи інтерфейсу CE під час довгих сканів (AOB, XRefs, Pointer Scan, UE Scan).
- Роздування списку MCP-інструментів до десятків тисяч токенів без можливості фільтрації за toolset.

---

## 3. Обмеження та середовище (Constraints)

- **Платформа:** Windows x64, Cheat Engine 7.5 / 7.6 (`cheatengine-x86_64.exe`, `cheatengine-x86_64-SSE4-AVX2.exe`).
- **CE Plugin SDK v6 (`cepluginsdk.h`):**
  - Експорт 3 функцій з Win64 ABI (`extern "system"`): `CEPlugin_GetVersion`, `CEPlugin_InitializePlugin`, `CEPlugin_DisablePlugin`.
  - **Критичний нюанс CE:** `PExportedFunctions ef`, переданий у `CEPlugin_InitializePlugin`, є тимчасовим блоком — його **обов'язково копіювати по значенню** у статичне сховище під час ініціалізації (перевіряючи `sizeofExportedFunctions`).
  - **Критичний нюанс CE 7.5/7.6:** поле `OpenedProcessID` у різних збірках може містити PID напряму або вказівник на `DWORD` — потрібна безпечна перевірка/хелпер (або синхронізація з `getOpenedProcessID()` при зміні процесу).
- **Lua 5.3 CE (`lua53-64.dll`):**
  - Lua в CE **не потокобезпечна**. Будь-яке звернення до `lua_State*` дозволене **виключно на головному потоці CE**.
  - Динамічна резолюція символів із вже завантаженої `lua53-64.dll` через `GetModuleHandleA` + `GetProcAddress` (без лінкування `.lib` на етапі компіляції).
- **Брендинг:** `XoRLiO` / `https://xorlio.net` (без жодних згадок старих ідентифікаторів).

---

## 4. Розглянуті архітектурні підходи

| Підхід | Суть | Плюси | Мінуси | Рішення |
| :--- | :--- | :--- | :--- | :--- |
| **A. Гібридний рушій (Нативний Rust + Прямий in-process Lua 5.3)** | HTTP/SSE/WebUI + ~130 важких RE-тулзів і UE4/UE5 на чистому Rust у фонових потоках; ~90 CE-внутрішніх тулзів + Mono/Unity/.NET через вшитий Lua-хелпер на головному потоці CE. | 10–100x швидкість, 0 фрізів UI, 100% покриття CE + Mono + UE, 1 файл `.dll`, нуль залежностей. | Потребує акуратної координації двох шарів (Rust + вшитий Lua). | **Обрано** |
| **B. Lua-first оболонка** | Rust DLL тримає лише HTTP/WebUI, а всі 214+ команд прокидає у вшитий `ce_mcp_bridge.lua`. | Найшвидший старт. | Усі важкі скани далі повільні в Lua і фрізять головний потік CE. | Відхилено |
| **C. 100% Pure Rust без Lua** | Використовуються тільки `ExportedFunctions` та WinAPI. | Не торкається `lua_State*`. | Втрачається ~40% функцій CE (`MemScan`, `AddressList`, `Structure`, `DBVM`, `monoscript`/`unityscript`, `evaluate_lua`). | Відхилено |

---

## 5. Архітектура системи (Підхід A)

```mermaid
flowchart TD
    AI["AI Agent (MCP Client)"] -->|Streamable HTTP /mcp або SSE /sse| HTTP["Axum HTTP Server (tokio background thread)"]
    Browser["Користувач (Браузер)"] -->|GET /ui + SSE /ui/events| HTTP

    HTTP --> Policy["Policy Engine & Toolset Filter"]
    Policy --> Router["Tool Dispatcher + Batch + Async Jobs"]

    Router -->|"Швидкий шлях (~140+ тулзів)"| Native["Native Rust Engine (Thread Pool)"]
    Router -->|"CE-внутрішній шлях (~95 тулзів)"| LuaDisp["Main-Thread Lua 5.3 Dispatcher (HWND_MESSAGE + PostMessageW)"]

    Native -->|"ef->Read/WriteProcessMemory, VirtualQueryEx, WinAPI"| Target["Цільова гра (x64 / x86)"]
    Native -->|"iced-x86, PE, SIMD AOB, UE4/UE5 Reflection"| Target

    LuaDisp -->|"CE Main Thread (lua_pcall + timeout)"| CELua["CE Lua 5.3 State (Embedded Helper + monoscript + unityscript + MemScan + DBVM)"]
    CELua --> CE["Cheat Engine Core"]
    CE --> Target
```

### 5.1. Шар 1 — CE Plugin FFI та Zero-Crash Guardrails (`ce_sdk`)
- **Меню CE (`ptMainMenu`):** реєструє рівно 3 пункти:
  1. `MCP: Start / Stop` (перемикач сервера)
  2. `MCP: Open Dashboard` (`ShellExecuteW` → `http://127.0.0.1:<port>/ui`)
  3. `MCP: Copy MCP URL` (копіює URL у буфер обміну Windows)
- **Ізоляція панік:** кожна експортована функція (`CEPlugin_*`) та кожен callback меню обгорнутий у `std::panic::catch_unwind`. Паніка логується в `%LOCALAPPDATA%\CE-MCP\plugin.log` і повертає безпечне значення, ніколи не перетинаючи FFI-кордон.
- **Чистий Shutdown (`CEPlugin_DisablePlugin`):**
  1. Сигналізує `CancellationToken` усім активним Async Jobs та HTTP-серверу.
  2. Чекає завершення фонових потоків із жорстким таймаутом (наприклад, 3 сек).
  3. Знімає активні MCP-брейкпоінти та відновлює потік гри, якщо вона була зупинена MCP-сесією.
  4. Знищує `HWND_MESSAGE` вікно диспетчера та відреєстровує пункти меню.

### 5.2. Шар 2 — Безпечний Main-Thread Lua 5.3 Dispatcher (`lua_bridge`)
- Під час `CEPlugin_InitializePlugin` (який гарантовано викликається на головному потоці CE) створюється приховане message-only вікно (`HWND_MESSAGE`) з власною `WndProc`.
- Коли фоновий HTTP/worker потік хоче виконати Lua-команду:
  1. Кладе задачу (`LuaRequest { func, json_args, oneshot_tx }`) у потокобезпечну чергу та надсилає `PostMessageW(hwnd, WM_MCP_LUA_EXEC, 0, 0)`.
  2. Чекає відповідь на `oneshot_rx` із жорстким таймаутом (за замовчуванням 15 сек, конфігурується для довгих операцій).
  3. **Чому `PostMessageW`, а не `SendMessageW` / `MainThreadCall`:** якщо CE відкрив модальний діалог або закривається, фоновий потік не зависає в дедлоці, а коректно отримує `TIMEOUT` / `SHUTDOWN`.
- Усередині `WndProc` (головний потік CE):
  - Бере `lua_State*` через `ef.GetLuaState()`.
  - Зберігає `lua_gettop(L)` до виклику і гарантовано відновлює стек після (захист від витоку Lua-стеку).
  - Викликає вшитий Lua-хелпер через `lua_pcall` із `debug.traceback` error handler-ом — будь-яка помилка Lua перетворюється на структурований JSON `{ success: false, error, error_code }`, а не на діалог помилки або краш CE.
- **Вшитий Lua-хелпер (`include_str!("lua/bridge_core.lua")`):** завантажується один раз в ізольовану таблицю `__ce_mcp_internal` (не засмічує `_G` і не конфліктує з іншими скриптами користувача).

### 5.3. Шар 3 — Захист цільової гри від крашів та зависань
1. **Валідація пам'яті перед читанням/записом:**
   - Усі читання йдуть через `ef.ReadProcessMemory` (якщо ініціалізовано) — це автоматично працює з DBK/kernel-драйвером CE і безпечно повертає `FALSE` на невалідних сторінках замість Access Violation.
   - Жорсткий ліміт на розмір одного читання (наприклад, 16 МБ за замовчуванням) та перевірка `VirtualQueryEx` перед масовими сканами (пропуск `PAGE_GUARD` та `PAGE_NOACCESS`, щоб не тригерити античіти й guard-pages).
2. **Безпечні брейкпоінти *(рішення автора дизайну)*:**
   - Callback-и брейкпоінтів у режимі логування (`mode="trace"`) завжди повертають `1` (continue) навіть при помилці всередині Lua-колбеку.
   - У режимі `mode="break"` **обов'язково увімкнений watchdog за замовчуванням** (таймаут 30 сек, налаштовується). При спрацюванні watchdog, розриві клієнта або `CEPlugin_DisablePlugin` плагін **спочатку знімає/деактивує брейкпоінт, а потім викликає `debug_continue`**, щоб гра гарантовано не зупинилася повторно на тій самій інструкції.
   - Відстеження ліміту 4 hardware breakpoint слотів (`DR0–DR3`).
3. **Безпечний Mono / Unity доступ:**
   - `mono_*` і `dotnet_*` спираються на штатні вбудовані механізми CE (`monoscript.lua`, `getDotNetDataCollector()`). Для `unity_*` (`unity_find_gameobjects`, `unity_get_components`) плагін використовує `unityscript.lua` якщо він присутній у CE, або безпечний read-only обхід через Mono/IL2CPP класи/статичні поля — **без небезпечних викликів Unity main-thread API з чужого потоку**.
   - Перед викликом `mono_*` перевіряється, чи цільовий процес живий і чи підтримує Mono/IL2CPP (`mono_isValid()`), щоб не інжектити `MonoDataCollector` у не-Unity гру.
   - Політика безпеки: `mono_attach` → tier `analysis`; `mono_invoke_method` → tier `patch` (заблокований у `readonly` / `analysis`), із попередженням та таймаутом.
4. **Безпечний UE4/UE5 доступ *(рішення автора дизайну)*:**
   - **100% зовнішній доступ без інжекції DLL у гру.**
   - Читання (`ue_detect`, `ue_find_objects`, `ue_read_property` тощо) — повністю read-only (включно з безпечним читанням `FString` і `TArray`).
   - `ue_write_property` (tier `patch`) **суворо обмежений безпечним in-place записом фіксованого розміру** (примітиви `int/uint/float/double`, бітмаски `BoolProperty`, `FVector`/`FRotator`/`FQuat`, вказівники). **Ніколи** не змінює довжину/алокації `FString` чи `TArray` ззовні, щоб не пошкодити купу (heap) гри.
   - **Охоплення версій UE:** основний фокус — **UE 4.25 – UE 5.5+** (`FNamePool` + `FField` + UE5 LWC `f64` вектори/ротатори) за еталоном `github.com/cheat-engine/UnrealEngineTools`, з опціональним fallback для UE 4.20–4.24 (`GNames`/`UProperty`).

### 5.4. Шар 4 — MCP-сервер, Політики та Вбудована Web-панель
- **Транспорти (на одному порті `127.0.0.1:<port>`, дефолт `8765` або автопідбір):**
  - `POST /mcp` + `GET /mcp` + `DELETE /mcp` — **MCP Streamable HTTP** (актуальна специфікація MCP).
  - `GET /sse` + `POST /messages` — **Legacy SSE** (для старіших клієнтів).
  - Опціональний Bearer-токен (увімкнено за замовчуванням або вимикається в Web-панелі для зручності локальної розробки).
- **Безпека Web-панелі `/ui` та профілів *(рішення автора дизайну)*:**
  - Профіль за замовчуванням при першому запуску: `full` із **`allow_shell = false`** (як у v1.2.0). Мапінг tier-ів (`readonly` < `analysis` < `patch` < `full`) успадковується з `tool_policy.py` (`evaluate_lua` і `debug_*` відповідно до v1.2.0; нові: `ue_detect`/`ue_read_*` → `read`, `mono_attach` → `analysis`, `mono_invoke_method`/`ue_write_property` → `patch`).
  - Захист `/ui` від локального CSRF та DNS-rebinding: сувора перевірка заголовків `Host` (лише `127.0.0.1` / `localhost`) та `Origin`, плюс кнопка меню `MCP: Open Dashboard` відкриває `http://127.0.0.1:<port>/ui?token=<session_token>`, що встановлює `HttpOnly; SameSite=Strict` cookie. Жоден сторонній сайт у браузері не зможе змінити профіль чи увімкнути `allow_shell`.
- **Конкурентність, стан і зміна процесу в CE *(рішення автора дизайну)*:**
  - Єдиний глобальний `AppState` для всіх підключених MCP-клієнтів і Web-панелі (оскільки CE працює з одним прикріпленим процесом), із серіалізацією ексклюзивних ресурсів CE (`MemScan`, дебагер).
  - Зміна налаштувань/toolset у Web-панелі автоматично надсилає активним MCP-сесіям `notifications/tools/list_changed`.
  - Фоновий PID-watcher відстежує зміну прикріпленого процесу в CE: при перемиканні на іншу гру автоматично інвалідує кеш `ue_detect`, статус `mono` і скасовує застарілі async jobs, прив'язані до старого PID.
- **Web-панель (`/ui`):** вшита в DLL (HTML/CSS/JS через `include_str!`), відкривається локально у браузері:
  - Статус сервера (Running/Stopped, PID і назва прикріпленого процесу, архітектура x64/x86, автовизначений рушій гри, статус Mono/UE/DBK/DBVM).
  - Готові кнопки копіювання: MCP URL, JSON-конфіг для Claude / Cursor / Antigravity / Windsurf.
  - Налаштування (зберігаються в `%LOCALAPPDATA%\CE-MCP\config.json`): порт, автостарт при запуску CE, профіль безпеки (`readonly` / `analysis` / `patch` / `full`), активні групи тулзів (`toolset`), `allow_shell`, токен авторизації.
  - Живий потік запитів AI (SSE `/ui/events`): назва тулза, час виконання в мс, статус OK/ERR, фільтр та очищення.
  - Вкладка **Game KB (Нотатки по іграх):** перегляд, редагування та експорт збережених структур, AOB-сигнатур, вказівників і нотаток для кожної гри.
  - Керування активними Async Jobs та Patch Journal (перегляд і кнопка `Undo` прямо з браузера!).

### 5.5. Шар 5 — Оптимізація спеціально для AI-агентів
1. **Slim Tool Schemas:** короткі, точні описи без повторень і без дублювання `outputSchema` / `structuredContent` (економія ~40% токенів контексту).
2. **Toolset-пресети (можна перемикати в Web-панелі або через query-параметр `?toolset=reverse,unreal`):**
   - `minimal` (~25 базових тулзів: процеси, пам'ять, базовий скан, дизасемблер, `evaluate_lua`).
   - `reverse` (~95 тулзів: усе для нативного RE).
   - `unity` (`minimal` + `mono`/`unity`/`dotnet` + `analysis`).
   - `unreal` (`minimal` + `unreal` + `analysis`).
   - `all` (усі 250+ тулзів).
3. **Уніфікований формат відповідей:**
   - Точний `int64` / hex (`"0x140001000"`), щоб JSON-парсери не губили точність на 64-бітних адресах.
   - Усі списки підтримують `offset` / `limit` / `total` / `returned`.
   - При помилці — структурований `error_code` (`NO_PROCESS`, `INVALID_ADDRESS`, `PERMISSION_DENIED`, `TIMEOUT`, `BUSY`, `NOT_FOUND`, `MONO_NOT_ATTACHED`, `UE_NOT_INITIALIZED`) + короткий `hint`, що робити далі.
4. **`batch_commands`:** дозволяє AI виконати до 100 читань/запитів за один HTTP round-trip.

---

## 6. Мапа інструментів (чистий AI-First дизайн)

> Оскільки зворотна сумісність зі старим мостом не потрібна, усі інструменти проєктуються в єдиному чистому стилі: без дублюючих функцій (наприклад, один універсальний `read_typed` замість 6 окремих обгорток там, де це економить токени), з єдиними параметрами та максимальною інформативністю для AI.

### A. Базове покриття всіх можливостей CE (13 функціональних груп)

| Група | Шлях виконання | Ключові можливості |
| :--- | :--- | :--- |
| `core` | Нативний Rust + Lua (`open_process`) | `ping`, `bridge_status` (з авто-підказкою про наявні записи в Game KB!), `batch_commands`, `start/get/wait/cancel/list_jobs`, `policy_info`, процеси/модулі/потоки |
| `memory` | Нативний Rust (`ef->Read/WriteProcessMemory`) | Читання/запис байтів, типізованих значень, рядків, структур, вказівників, `compare`, `checksum`/`md5`, `snapshot`/`diff`, `alloc`/`free`/`protect`, Patch Journal (`list`/`undo`/`drop`) |
| `scan` | Гібрид: `aob_scan*` → Нативний SIMD Rust; `memscan_*` → Lua (`MemScan`/`FoundList`) | Надшвидкий SIMD AOB-скан + повноцінний CE MemScan (`first`/`next`/`between`/`unknown`/persistent) |
| `analysis` | Нативний Rust (`iced-x86` + паралельний сканер) | PE (`info`/`exports`/`imports`/`functions` `.pdata`/`tls`), RTTI, `find_xrefs`, `find_string_refs`, `find_code_caves`, `find_pointer_path`, `recover_struct`, IDA import/export |
| `symbols` | Гібрид: `ef->sym_*` + Lua | Резолюція адрес/символів, `register_symbol`, `reinitialize_symbols`, Windows/Kernel symbols |
| `structures` | Lua (`createStructure`, `dissect`, XML) | Створення, редагування, dissect і XML-експорт структур CE |
| `table` | Lua (`getAddressList`, `load/saveTable`) | Повне керування Cheat Table і Memory Records |
| `debug` | Lua (`debug_setBreakpoint`, контекст, LBR, XMM) + Rust watchdog | Брейкпоінти (`trace`/`break`), регістри, стек, обов'язковий watchdog для захисту від зависання гри |
| `asm` | Гібрид: `iced-x86` + `ef->AutoAssemble` / Lua | Дизасемблювання, асемблювання, `auto_assemble`, `auto_assemble_check`, генерація інжекшн/хук-скриптів |
| `exec` | Lua (`evaluate_lua`, `executeCodeEx`, `injectDLL`, `compile_c_code`) | Пряме виконання Lua 5.3 у CE, виклик нативних функцій, інжекція DLL, TCC C-компілятор |
| `system` | Нативний Rust (WinAPI) + `allow_shell` gate | Вікна, буфер обміну, клавіші, екран, файли |
| `gui` | Lua (через Main-Thread Dispatcher) | Взаємодія з UI CE |
| `kernel` | Lua (`dbk_*`, `dbvm_*`) + `ef->GetCR3/GetPhysicalAddress` | Підтримка DBK/DBVM, CR3, фізичної пам'яті |

### B. Нова група 14: `mono` — Mono / Unity / .NET (18 інструментів, через вбудовані `monoscript.lua` + `unityscript.lua` + `getDotNetDataCollector()`)
- `mono_attach` (безпечний запуск `LaunchMonoDataCollector()` з перевіркою процесу)
- `mono_status` (чи активний Mono/IL2CPP, версія колектора, список доменів)
- `mono_enum_domains`, `mono_enum_assemblies`, `mono_enum_classes` (з фільтром по імені/namespace і пагінацією)
- `mono_find_class`, `mono_get_class_fields` (імена, типи, офсети, static-флаги), `mono_get_class_methods` (сигнатури, параметри, адреси)
- `mono_compile_method` (JIT-компіляція методу та повернення нативної адреси в пам'яті!)
- `mono_find_method` (швидкий пошук `Class::Method` по всіх збірках)
- `mono_get_object_class` (визначення класу за адресою живого об'єкта)
- `mono_dissect_object` (рекурсивне читання всіх полів об'єкта за класом)
- `mono_get_static_field`, `mono_set_static_field`
- `mono_invoke_method` *(tier: `patch`, з попередженням та таймаутом)*
- `mono_export_class_to_ce_structure` (створення CE Structure з Mono-класу)
- `unity_find_gameobjects` / `unity_get_components` (інспекція ієрархії Unity через `unityscript.lua`)
- `dotnet_enum_classes` (для звичайних .NET / CoreCLR застосунків через `getDotNetDataCollector()`)

### C. Нова група 15: `unreal` — Нативний Unreal Engine 4/5 інспектор (12 інструментів, 100% Rust за алгоритмом `cheat-engine/UnrealEngineTools`)
- `ue_detect` — автоматично визначає версію UE4/UE5 (4.20–5.5+), знаходить `GObjects` (`FUObjectArray`), `FNamePool` / `GNames`, `GWorld` / `GEngine` та офсети `UObject`/`UStruct`/`FProperty`/`FField` (із можливістю передати ручні адреси, якщо гра обфускована).
- `ue_status` — показує знайдені кореневі адреси, кількість об'єктів, версію движка, статус кешу.
- `ue_resolve_fname` — перетворює `FName` index → рядок.
- `ue_find_objects` — миттєвий пошук живих `UObject` за іменем або класом (з пагінацією).
- `ue_get_object` — повертає повний шлях (`Outer` ланцюжок), `Class`, `Flags`, адресу об'єкта.
- `ue_get_class_layout` — повна схема полів `UClass`/`UStruct` з урахуванням `SuperStruct` (імена, типи `FProperty`, офсети, розміри, bitmask для `BoolProperty`).
- `ue_read_property` / `ue_write_property` — читання властивості об'єкта за іменем (включно з `FString`, `TArray`, `FVector`, `FRotator`, `BoolProperty` бітмасками, `ObjectProperty` вказівниками) та безпечний in-place запис фіксованих типів (`int/uint/float/double`, `BoolProperty`, `FVector`/`FRotator`/`FQuat`, вказівники; без зовнішніх heap-алокацій `FString`/`TArray`).
- `ue_find_functions` — список `UFunction` класу разом із нативною адресою `ExecFunction` (для хуків і дизасемблювання!).
- `ue_get_world` — швидкий дамп `GWorld` → `PersistentLevel` → `Actors` / `OwningGameInstance` / `LocalPlayers` / `PlayerController` / `AcknowledgedPawn`.
- `ue_dump_sdk_class` — генерує компактний C++-подібний заголовок класу з офсетами (ідеально для AI-агента за 1 виклик).
- `ue_export_to_ce_structure` — експортує `UClass` прямо в Cheat Engine Structure.

### D. Нова група 16: `kb` — Персистентна база знань по кожній грі / процесу (10 інструментів, 100% нативний Rust)
Зберігається автоматично в `%LOCALAPPDATA%\CE-MCP\games\<game_id>.json` із прив'язкою до відбитка гри (`exe_name` + `PE TimeDateStamp` + `SizeOfImage`). Коли AI підключається до вже дослідженої гри, він миттєво отримує всі раніше знайдені структури, вказівники, сигнатури та нотатки без повторного реверсу з нуля!
- `kb_get_summary` — компактний огляд усього відомого по поточній грі (список структур типу `Player`/`Enemy`/`Camera`, збережені функції/сигнатури, теги, останні нотатки, статус збігу версії PE).
- `kb_save_struct` / `kb_get_struct` / `kb_list_structs` — збереження й читання іменованих структур (`Player`, `Enemy`, `Camera`, `Inventory`) з полями, типами, офсетами та коментарями.
- `kb_read_struct` — читає живу пам'ять за адресою одразу за схемою збереженої в KB структури (наприклад, `kb_read_struct("Player", addr)`).
- `kb_save_symbol` — зберігає важливу функцію або глобальний вказівник (ім'я, категорія, RVA, AOB-сигнатура, pointer chain, calling convention, нотатка, готовий AA-скрипт).
- `kb_resolve_symbols` — **автоматично пере-знаходить** усі збережені AOB-сигнатури та pointer chains після перезапуску або оновлення гри (за мілісекунди повертає свіжі живі адреси та позначає зламані сигнатури).
- `kb_save_note` / `kb_search` — збереження довільних RE-нотаток (формули урону, система координат, нотатки по античіту) та повнотекстовий пошук по структурах, символах і нотатках гри.
- `kb_export_markdown` — експортує всю базу знань гри в читабельний Markdown-звіт або імпортує/бекапить у JSON.

### E. Нова група 17: `native_re` — Високошвидкісні AI-First Rust RE-інструменти (12 інструментів)
- `disassemble_function_cfg` — побудова Control Flow Graph (базові блоки, переходи, цикли, виклики) через `iced-x86`.
- `watch_memory_diff` — високочастотний нативний моніторинг ділянки пам'яті (60–1000 Гц) на зміни **без брейкпоінтів і без дебагера** (повертає які саме офсети змінилися і як).
- `resolve_vtable` — за адресою об'єкта/vtable повертає RTTI-ім'я класу, список віртуальних методів, їхні модульні RVA та межі з `.pdata`.
- `dump_module` — швидкий дамп завантаженого модуля з пам'яті на диск із корекцією секцій PE.
- `aob_scan_all_modules` — паралельний SIMD AOB-скан по всіх модулях/регіонах процесу за мілісекунди.
- `find_pointer_chains_parallel` — багатопотоковий нативний pointer scanner із фільтрацією по модулях і збереженням у pointer sets / Game KB.
- `auto_identify_engine` — за 1 виклик визначає рушій гри (Unity Mono, Unity IL2CPP, Unreal 4/5, Godot, Source, .NET, Native C++), модулі античіту та рекомендує оптимальний `toolset`.
- `smart_struct_probe` — отримує адресу + розмір і евристично класифікує кожен слот пам'яті: валідні вказівники, vtable + RTTI, `float` у типових ігрових діапазонах (координати, HP, `[0..1]`), UTF-8/UTF-16 рядки, `TArray`/`std::vector`-трійки — різко прискорює реверс невідомих структур для AI.
- `find_callers_and_callees` — миттєвий граф викликів (хто викликає цю функцію і що викликає вона) через `.pdata` + `iced-x86`.
- `generate_stable_aob` — автоматично генерує мінімальну **унікальну** AOB-сигнатуру навколо інструкції через `iced-x86`, автоматично маскуючи RIP-relative зміщення, `rel32` та динамічні операнди, і перевіряє її унікальність по модулю.
- `diff_memory_snapshots_labeled` — порівнює два снапшоти пам'яті з накладанням структури з Game KB і показує, *які саме іменовані поля* змінилися.
- `read_pointer_chain_typed` — розіменовує багаторівневий ланцюжок вказівників і одразу декодує фінальне значення або структуру з Game KB за 1 виклик.

---

## 7. Поетапна стратегія доставки *(рішення автора дизайну)*

Проєкт реалізується вертикальними зрізами (milestones), щоб на кожному етапі мати робочу `.dll`, яку можна перевірити в живому Cheat Engine:
- **Milestone 1 — Скелет DLL + PoC у CE:** `cdylib`, експорти CE SDK v6, 3 пункти меню, `HWND_MESSAGE` Lua 5.3 dispatcher, `tokio`/`axum` (Streamable HTTP + SSE), базова Web-панель `/ui` із захистом CSRF/Origin, перші базові тулзи (`ping`, `bridge_status`, `auto_identify_engine`, `read_memory`, `write_memory`, `evaluate_lua`).
- **Milestone 2 — Інфраструктура + Game KB + Нативний швидкий шар:** Policy Engine, Async Jobs, Patch Journal, `batch_commands`, PID-watcher, **група `kb` (база знань по іграх)**, нативні `core`, `memory`, `system`, `analysis` та **`native_re`** (`disassemble_function_cfg`, `watch_memory_diff`, `resolve_vtable`, `dump_module`, `aob_scan_all_modules`, `smart_struct_probe`, `generate_stable_aob`, `find_pointer_chains_parallel` тощо).
- **Milestone 3 — Повне покриття CE + Mono / Unity / .NET:** `scan` (`MemScan`), `symbols`, `structures`, `table`, `debug` (з обов'язковим watchdog), `asm`, `exec`, `gui`, `kernel` + група `mono` (18 тулзів).
- **Milestone 4 — Нативний Unreal Engine 4/5 + Полірування Web-панелі + Реліз:** група `unreal` (12 тулзів за `UnrealEngineTools`), вкладка Game KB у Web-панелі `/ui`, повна перевірка стабільності на реальних іграх та фінальна релізна збірка.

---

## 8. Залишається на розсуд реалізатора (Left to the Builder)

- Точна розбивка на Cargo-крейти / модулі всередині репозиторію `Rust-CheatEngine-MCP`.
- Конкретні версії залежностей (`tokio`, `axum`, `serde`, `serde_json`, `windows-sys` / `windows`, `iced-x86`, `rayon`, `tracing`).
- Візуальне оформлення вбудованої Web-панелі `/ui` (сучасний темний технічний інтерфейс, без зовнішніх CDN — усе інлайново в DLL).
- Структура юніт-тестів (тестування MCP-протоколу, Policy Engine, PE/UE/CFG парсерів на синтетичних буферах) та інтеграційних тестів у живому Cheat Engine.
