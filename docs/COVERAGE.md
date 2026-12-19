# Coverage inventory

The local report reads one explicitly supplied Codex TOML file. It never changes configuration or starts servers. Supply the exact absolute executable and gateway configuration paths used in the Codex entry.

## Run

~~~powershell
$ClientConfig = Join-Path $HOME ".codex/config.toml"
uv run --locked myshield coverage --client-config $ClientConfig --gateway-executable "$PWD/.venv/Scripts/myshield.exe" --gateway-config "$PWD/examples/gateway.json"
~~~

## Interpret

| State | Meaning |
| --- | --- |
| configured_unverified | The entry matches the specified gateway command and arguments. Runtime mediation has not been verified. |
| known_unmediated | The file declares a direct command or URL outside the specified gateway entry. Review the route and consider configuring a gateway. |
| unknown | The entry is disabled, malformed, or differs from the expected gateway options. |
| mediated | Reserved for independently verified runtime evidence. This report never assigns it. |

The report describes configuration declarations. A command can itself launch a wrapper, so its actual behavior remains unverified. Disabled entries are reported as unknown with a reason. The report omits commands, arguments, URLs and environment values.

Codex can load project, profile, system, plugin and command-line configuration in addition to the supplied file. This report does not resolve those layers or discover every bypass. Direct client tools are outside its scope. Review the effective configuration and verify live gateway traffic separately. No configuration is modified.

See the [Codex configuration guide](https://developers.openai.com/codex/config-basic/) for configuration precedence.

## Local dashboard

Add `--html coverage-report.html` to the coverage command to create a self-contained HTML report. Open the file locally in a browser. The command also prints the JSON inventory.

The output file must be new. Choose a private location if server names are sensitive. The report uses escaped text, includes no scripts or remote resources, and does not establish live mediation.
