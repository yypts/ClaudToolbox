# Project-level presets

`sqli-tui` loads presets from three layers, later layers winning:

1. built-in `sqli_tui/presets/{injections,functions,waf,metadata}.yaml`
2. this directory (`<project>/presets/`), where `<project>` is the current
   working directory (or `--project-dir`)
3. `~/.sqli-tui/`

Files read at each layer:

| Layer | Injection snippets | Function presets | WAF profiles | Metadata queries |
| --- | --- | --- | --- | --- |
| Project | `presets/injections.yaml`, other `presets/*.yaml` / `*.yml`, then `presets/presets.yaml` | `presets/functions.yaml` | `presets/waf.yaml`, `presets/waf.yml` | `presets/metadata.yaml`, `presets/metadata.yml` |
| User | `~/.sqli-tui/injections.yaml`, other `~/.sqli-tui/*.yaml` / `*.yml`, then `~/.sqli-tui/presets.yaml` | `~/.sqli-tui/functions.yaml` | `~/.sqli-tui/waf.yaml`, `~/.sqli-tui/waf.yml` | `~/.sqli-tui/metadata.yaml`, `~/.sqli-tui/metadata.yml` |
| Built-in | `sqli_tui/presets/injections.yaml` | `sqli_tui/presets/functions.yaml` | `sqli_tui/presets/waf.yaml` | `sqli_tui/presets/metadata.yaml` |

`functions.yaml` is reserved for function presets, `waf.yaml` / `waf.yml`
for WAF profiles, and `metadata.yaml` / `metadata.yml` for the server metadata
query library.  All other YAML files in the project/user directories are
treated as injection snippets.  `presets.yaml` is loaded last within its
layer, so it wins over the other injection files there.

See `../examples/presets.yaml`, `../examples/functions.yaml`,
`../examples/waf.yaml` and `../examples/metadata.yaml` for minimal files.
Copy them here or into `~/.sqli-tui/`, then restart the app.

## Snippet append and replacement

A plain list appends to an existing group:

```yaml
mysql:
  "UNION 探测":
    - "' UNION SELECT 99-- -"
```

Use the extended form to replace a full group, or remove it:

```yaml
mysql:
  "时间盲注":
    replace: true
    fragments:
      - "' AND SLEEP(9)-- -"
  "探测确认":
    remove: true
```

SQLite uses the same shape under `sqlite:`.  A quick time-based example:

```yaml
sqlite:
  "逻辑判断":
    - "' AND 1=0-- -"
```

## Function override

Match both `dialect` and canonical `name` to replace a built-in function.
Function placeholders use `{arg}` names; unknown placeholders stay selected
for the user to fill.  The built-in files use the same schema, so they are
good copy-paste examples.  `sqlite` is a valid `dialect` value.

## WAF profile override

A WAF file is a list of profiles (or a mapping with a `profiles:` key).  The
same `name` replaces the built-in profile; a new name appends to the left-side
WAF selector.

```yaml
- name: "space_comment"
  title: "团队版空格注释"
  description: "覆盖内置空格注释预设"
  rules:
    - mode: "literal"
      pattern: " "
      replacement: "/**/"

- name: "team_rule"
  title: "团队自定义"
  description: "先改关键字，再做空格注释"
  rules:
    - mode: "regex"
      pattern: '\bUNION\b'
      replacement: "UnIoN"
      flags: ["IGNORECASE"]
    - mode: "literal"
      pattern: " "
      replacement: "/**/"
```

Rule modes: `literal`, `regex`, `urlencode`, `double_urlencode`,
`alternate_case`, `html_escape`.  Regex flags: `IGNORECASE`, `MULTILINE`,
`DOTALL`, `VERBOSE`.  Rules are applied in order to the SQL input to produce
the read-only WAF result; the SQL editor itself is never modified.  Ad-hoc
rules added from the GUI's **自定义规则…** dialog last for the current session
only.

The loader supports a practical YAML subset (mappings, sequences, quoted
scalars, inline lists/maps, comments) and accepts JSON too.  It does not
require PyYAML.


## Metadata query override

`metadata.yaml` is a list of entries.  Same `dialect` + same `name` replaces a
built-in query; a new name appends to that dialect's Ctrl+M query library.

```yaml
- name: "mysql_column_comments"
  dialect: "mysql"
  category: "column"
  title: "列名、注释与字段用途"
  purpose: "一次获取列名和注释，快速了解字段业务含义"
  query: "SELECT GROUP_CONCAT(CONCAT(column_name, '=', column_comment) ORDER BY ordinal_position SEPARATOR '; ') FROM information_schema.columns WHERE table_schema = DATABASE() AND table_name = '{table}' AND column_comment <> ''"
  notes: "插入后 {table} 会被选中"
```

Required fields: `name`, `dialect`, `category`, `title`, `purpose`, `query`.
Optional: `notes`.  Recommended categories are `database`, `schema`, `table`,
`column`, `identity`, `version`; a custom category is preserved and shown.
`{table}` (and any other `{name}` placeholder) is selected after insertion,
with Tab moving to the next placeholder.  Queries are plain SQL text only;
sqli-tui never connects to or executes against a server.
