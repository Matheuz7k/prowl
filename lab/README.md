# prowl lab target

`com.prowl.target` is a deliberately vulnerable app. It exists so you can exercise
every prowl module against a known surface without touching software you do not own.

Build and install it:

```
cd lab
./gradlew :app:assembleDebug
adb install -r app/build/outputs/apk/debug/app-debug.apk
adb shell am start -n com.prowl.target/.MainActivity
```

The launcher activity seeds the database and plants the lab files on first run, so
start it once before attacking.

## Exported components and what each one gives up

| Component | Type | Weakness | Canary |
| --- | --- | --- | --- |
| `MainActivity` | activity | launcher, seeds the lab data | none |
| `SecretActivity` | activity | calls `setResult` with a token for the caller | `PROWL{activity_result_leak}` |
| `CrashActivity` | activity | `Integer.parseInt` on an unchecked extra, then an array write | none, it crashes |
| `WebViewActivity` | activity | loads a URL taken from the deeplink query string | reflects `PROWLDEEPLINK` in logcat |
| `ExportedService` | service | `Integer.parseInt` on the `count` extra, throws on `cmd` starting with `crash` | none, it crashes |
| `AdminReceiver` | receiver | writes `is_admin` to shared preferences from any broadcast | visible through `ConfigProvider` |
| `WipeReceiver` | receiver | deletes the public lab files on any broadcast | file list shrinks in `LabFileProvider` |
| `NotesProvider` | provider | builds SQL by string concatenation in `query`, no permission on write | `PROWL{sqli_canary}` in the `secret` column |
| `LabFileProvider` | provider | `openFile` joins `uri.getPath()` with no canonical check | `PROWL{path_traversal}` in `files/secret/flag.txt` |
| `ConfigProvider` | provider | returns API keys, a JWT, and an email to any caller | `PROWL{config_leak}` |
| `PrivateProvider` | provider | exported but guarded by a signature permission, so it is not reachable | `PROWL{locked_provider}` |

## Reset

```
adb uninstall com.prowl.target
```

Reinstall and relaunch `MainActivity` to restore the seed data.
