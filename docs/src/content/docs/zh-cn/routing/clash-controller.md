---
title: "Clash控制器"
description: "shoes clash 控制器配置。"
---

CLI 可以公开 Clash API 的记录子集。除非配置了监听器，否则控制器将被禁用。它不会改变现有组的循环行为。

```yaml
- clash_api_address: "0.0.0.0:9090"
  secret: "replace-with-a-strong-secret"
  cors_origins: ["https://dashboard.example.com"]

- clash_api_path: "/run/shoes/clash.sock"
  secret: "replace-with-a-local-secret"

- cache_file_path: "./cache.db"
```

`clash_api_address` 使用普通服务器地址语法接受一个地址或一个列表。每个条目使用 `clash_api_address` 或 `clash_api_path`。多个条目共享选择器、连接、计数器和资源预算；他们不是单独的租户。每个都有自己的秘密和浏览器起源。监听器定义和 `cache_file_path` 需要重新启动才能更改。

每个监听器都需要非空密钥。HTTP 使用 `Authorization: Bearer <secret>`；支持的 WebSocket 升级请求也可以使用 `?token=`。浏览器来源必须与 `cors_origins` 完全匹配，除非 `cors_origins: ["*"]` 明确允许所有来源，包括不透明来源（`null`）。该要求适用于 HTTP 和 WebSocket 请求，且不会关闭身份验证。尽可能指定确切来源；使用 `*` 时，任意网站都能尝试发起经过身份验证的请求，因此应使用足够长的随机密钥。默认的空列表允许不带 Origin 标头的已认证客户端，但拒绝带 Origin 标头的请求。只有单独的 `*` 才是通配符；不接受字面值 `null`。可选的 `allow_private_network: true` 会为允许的来源启用专用网络预检响应，并不能绕过混合内容限制。应使用防火墙和外部 TLS 终止保护 TCP。Unix 套接字必须使用现有的仅所有者可访问目录中的绝对路径，并以 `0600` 权限创建。浏览器要访问 Unix 套接字，需要 HTTP 反向代理。

明确选择手动选择：

```yaml
- client_group: outbound
  type: selector
  default: east
  client_chains:
    - chain:
        - name: east
          address: "east.example.com:1080"
          protocol: {type: socks}
    - chain:
        - name: west
          address: "west.example.com:1080"
          protocol: {type: socks}
```

规则继续使用 `client_chain: outbound`。选择器选择直接命名的成员或引用的组；内联客户端、池包装和多跳成员必须具有 `name`。命名规则、`Relay` 节点和不同跳数的备选路径见[完整路径组](/zh-cn/routing/groups/#client-group)。组的类型字段为 `type`：`round-robin`（默认值）、`selector`、`url-test` 或 [`fallback`](#fallback-groups)。已移除的 `strategy` 字段和未知类型都会报错。轮询按直接备选项分配权重，而不是将叶节点展平；重复成员和现有 UDP 过滤行为保持不变。不支持 UDP 的选定分支会使新 UDP 流失败，而不是静默回退。选择更改仅影响新流；现有流、UDP 目的地、DNS 连接和 WireGuard 关联保持固定，直到重新打开。可选的客户端和服务器/TUN `name` 字段提供稳定的仪表板身份。自动生成的匿名名称仅在定义位置不变时保持稳定。

未命名的内联客户端使用 `client-N-M` 作为目录标识，但 `address` 和 `bind_interface` 均未设置的直连客户端使用 `DIRECT`。为每个客户端设置 `name` 可提供易读标签；为外层链命名不会重命名其中的客户端。

连接的 `chains` 按跳数倒序列出选定客户端（最后一跳在前），随后列出其所属的组。包含多跳的组只在这些跳之后报告一次；独立重复引用的组仍会重复出现。这是选择过程的记录，不是网络连接列表。若初始 `DIRECT` 阶段后面还有代理，它会连接该代理，而非最终目的地。

自动选择不需要控制器监听器或缓存文件：请参阅 [URL 测试示例](/zh-cn/examples/url_test/) 了解完整文件。

```yaml
- client_group: fastest
  type: url-test
  url: "https://probe.example.com/generate_204"
  interval: 300       # seconds, 1..86400
  timeout: 5000       # milliseconds, 1..60000, no longer than interval
  tolerance: 50       # milliseconds, 0..65535
  lazy: true
  client_chains:
    - chain:
        - name: east
          address: "east.example.com:1080"
          protocol: {type: socks}
    - chain:
        - name: west
          address: "west.example.com:1080"
          protocol: {type: socks}
```

`url-test`只需要`url`；上面的值是其他默认值。探测策略拒绝的文字 URL 地址（包括环回、链路本地、多播、未指定和综合基准地址）是配置错误。本地解析的主机名在探测时遵循相同的目标策略。与配置或保留的假 IP 范围重叠的文字 URL 也会被拒绝。 `default` 仅用于选择器，`tolerance` 仅用于 `url-test`。`url`、`interval`、`timeout` 和 `lazy` 用于 `url-test` 和 `fallback`。成员必须是非空且不同的；支持对嵌套组的引用。建议为自动内联成员使用显式名称。

选择对配置的 URL 使用符合该跃点和传输条件的成员中最快的新鲜健康结果。健康的现任成员将保持选中状态，除非另一个成员将其延迟改善超过 `tolerance`。 TCP和UDP有单独的现任；即使其最快的 TCP 成员不支持 UDP，自动组也可以选择支持 UDP 的替代方案。嵌套手动选择器仍然限制资格，中间链跳只需要 TCP 支持。更改选择会影响新连接，而不是已建立的流或关联。

激活后会执行一次初始检查，包括延迟检查组。此后，`lazy: true` 通常只检查上一个间隔内被新转发连接使用过的组。每次有效的手动选择器更改也会使所有 URL 测试组到期，包括与该选择器无关的空闲延迟检查组。正在进行的轮次结束后才会启动新检查。探测、仪表板读取和 WireGuard 承载层维护都不算作使用。通过 WireGuard 端点的新出站连接会唤醒其承载层组（包括嵌套承载层），但不改变现有关联。仅入站端点和长期流需要 `lazy: false` 才能持续检查。`lazy: false` 也检查空闲组。超过 `2 * interval + timeout` 的样本视为过期，不能凭延迟胜出。没有新鲜的健康结果时（启动、全部失败、样本过期或探测在本地不可用），保留符合条件的当前成员，或按配置顺序选择第一个符合条件的成员。这是尽力而为的路由，而不是失败关闭路由。

明确的远程连接错误会请求限速重新检查（最多每秒一次），但不会因为不同的用户目标失败，就将配置的 URL 标记为失败。本地过载和不支持的操作不会影响健康状态。HTTP/2 适配器会保留可用于此分类的传输错误原因。如果协议用通用取消替换原始错误，则只能尽力判断；例如，XHTTP 上传取消可能丢失原始原因并被算作远程失败。用户负载不会在候选成员之间重试。探测使用 HTTP HEAD，接受任意 HTTP 响应状态，不跟随重定向，并验证 HTTPS 证书。检查使用当前代的受保护系统探测解析器和各成员声明的链，而不是调用者的外围路由或 DNS 引导配置。后台结果仅更新执行检查的组。具有相同规范化 URL 和通配符/默认预期状态的 API 探测也会更新匹配的组；其他 URL 和显式预期状态不能覆盖选择样本。嵌套自动组使用各自共享的组状态。

定期探测和 API 探测共享 16 个并发探测额度。每个自动成员检查在获得执行名额后才开始计算完整超时；等待容量不会消耗其超时预算，也不会改变健康状态。已获准执行的检查超时会记录为失败。到期组按目录顺序启动，每轮按配置顺序检查成员。轮次没有整体截止时间，在负载下可能超过配置的间隔。持续饱和时，应缩小组规模或调整超时/间隔，否则可能出现尚未探测或样本过期的成员。调度粒度为一秒，同一组内轮次不重叠；某组的慢轮次仍在进行时，其他组可以运行。激活或重新加载会取消旧工作并拒绝过时结果；中断的轮次在所属代恢复后立即重新具备执行资格。新提交的代从未探测的健康状态开始。

节点和组的 API 探测都有包含排队时间的请求级截止时间。节点探测遇到 16 个名额全部占用时会等待空位，若一直没有空位则返回 504。排队后才获准执行的检查若到期，结果视为不确定，保留原健康状态。API 批次优先安排没有完整预算 API 尝试的成员，再安排此类尝试最早的成员；自动轮次不记录也不使用这些优先级。较长的自动轮次可能连续占用容量，跨越多个成员超时，使 API 探测超时。

控制器报告 `type: URLTest`、组的 TCP `now`、可选 `udpNow`、`testUrl` 和选定成员的 `health`（`unprobed`、`healthy`、`dead` 或 `stale`）。只有新鲜健康结果的 `alive` 为 true。自动组不接受手动选择 PUT；自动选择既不固定也不持久化。叶节点历史仍限于每个 URL 十个样本、最多八个 URL。自动选择保留配置 URL 的样本，不受 API 历史淘汰影响。配置 URL 的完整预算 API 尝试时间戳也不会被淘汰；其他尝试 URL 对每个成员分别在过滤和未过滤探测中限制为八个。

同一 URL 测试组的所有引用共享样本以及 TCP/UDP 当前成员。不存在路由上下文、每处引用独立的探测轮次或上下文采样器。转发和仪表板选择查询同一组状态，并受各调用者的传输能力筛选约束。仪表板读取不会改变转发的当前成员。任何有效的手动选择器更改都会清空所有 URL 测试样本及当前成员，并使在途结果失效，即使组与该选择器无关。选择相同的有效选项则保留样本。组会重新到期，但必须等待活动轮次结束；不维护选择器依赖图。外围路由选择不会产生额外的健康状态身份。声明为成员的完整链会接受端到端探测；外部调用者添加的前置和后置路径不在探测范围内。FFI 不支持 URL 测试组。探测连接器使用独立的轮询计数器，因此探测不会推进转发计数器。

<a id="fallback-groups"></a>
### 故障转移组

`fallback` 组按配置顺序，让新连接使用第一个通过检查的成员。排名更靠前的成员再次通过检查后，新连接会回到该成员。延迟不影响选择。`direct` 可以作为成员，例如用作最后的选择。完整文件请参阅[故障转移示例](/zh-cn/examples/fallback/)。

```yaml
- client_group: with-backup
  type: fallback
  url: "https://probe.example.com/generate_204"
  interval: 300       # seconds, 1..86400
  timeout: 5000       # milliseconds, 1..60000, no longer than interval
  lazy: true
  close_on_failure: false
  client_chains:
    - chain:
        - name: primary
          address: "primary.example.com:1080"
          protocol: {type: socks}
    - chain:
        - name: backup
          address: "backup.example.com:1080"
          protocol: {type: socks}
    - chain: [direct]
```

只有 `url` 是必填项；上面的其他值均为默认值。设置 `tolerance` 会报错。检查、`lazy`、连接错误后的重新检查、限制、UDP 筛选和 API 报告均与上文的 `url-test` 相同，控制器中显示 `type: Fallback`。只有选择方式不同：

- 只要成员最近一次检查成功，无论过去多久，都视为健康。结果过期只影响报告的 `health`，不影响选择。否则，唤醒空闲组的那次检查会把连接交给最先响应的成员。
- 一旦有其他成员健康，尚未检查过的成员就会被跳过。在第一个结果到达之前，新连接使用第一个符合条件的成员。
- 所有成员都不可用时，新连接继续使用上次选中的成员；若从未选中过，则使用第一个符合条件的成员。该组本身不会阻断流量，也不会自行添加 `direct`。

故障转移通常在约 `interval + timeout` 内完成；若先有连接经该组失败，则约为 `timeout` 加一秒。除非设置了 `close_on_failure`，无论是成员失败还是首选成员恢复，已打开的连接都留在原来的成员上。HTTP 检查不能证明 UDP 可用。

#### 关闭失败成员上的连接

设置 `close_on_failure: true` 后，一旦某个成员检查失败且另有成员可用，经该组走这个失败成员的 TCP 连接和 UDP 流会被关闭，使应用程序重新连接，而不是停留在失效的路径上。仍在经该成员建立中的连接会失败。这既包括正在使用的成员，也包括组已经回到更靠前成员而离开的成员。单纯回到靠前成员不会关闭任何连接。没有任何成员可用时不关闭连接；等某个成员恢复可用时，失败成员上的连接才会关闭。

- 经其他组或规则到达同一成员的连接保持打开，包括未设置该选项的 `fallback` 组。
- 对于嵌套组和多跳路径，连接属于为其路径做过选择且设置了该选项的每个 `fallback` 组，其中任何一个都可以关闭它。
- 重新加载后，按组名和成员名继续跟踪已打开的连接。如果组或成员已删除，或组不再设置该选项，连接保持打开。
- `lazy` 组在仍有此类连接打开时会继续检查。

该选项只能用于 `fallback` 组。它不同于 sing-box 的 `interrupt_exist_connections`，后者在可用成员之间切换时也会关闭连接。

<a id="persistence"></a>
## 持久化

所有输入文件中只允许有一个 `cache_file_path`。它的缺失会导致持久性失效；相对路径根据进程工作目录进行解析。该文件是 shoes 特定版本的 JSON，而不是 sing-box/Mihomo 数据库。父目录必须存在，并且 Unix 缓存/锁定文件必须是私有的。显式 API 选择优先于 `default`，然后是第一个成员。启动/重新加载从不保存默认值或重写 YAML。每个接受的选择 PUT 都会在发布新选择之前保存。失败的保存使路由保持不变。原子替换后的错误可能会在磁盘上留下未确认的选择；日志报告了这种持久性的不确定性。已删除组的已保存条目将被保留。读取和写入均限制为 1 MiB；仅当 shoes 停止时删除过时的条目。

<a id="reload-status"></a>
## 重新加载状态

`GET /configs` 带有 shoes 特有的 `shoesReload` 对象。改写配置并发送 SIGHUP 的程序可以据此判断这些文件是否已经生效。认证方式与其他端点相同。

```json
{
  "generation": 1,
  "configSha256": ["9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"],
  "attempts": 1,
  "last": {
    "applied": false,
    "configSha256": ["60303ae22b998861bce3b28f33eec1be758a213c86c93c076dbe9f558c11c752"],
    "error": {"stage": "prepare", "kind": "invalid_input"}
  }
}
```

| 字段 | 含义 |
| --- | --- |
| `generation` | 已接受配置的编号，与连接的 `shoesGeneration` 相同。每次接受重新加载后增大，但可能跳号。 |
| `configSha256` | 该代各命令行配置文件的 SHA-256，按顺序排列，格式与 `sha256sum` 输出一致。证书、规则列表等被引用文件不计入。 |
| `attempts` | 进程启动以来已完成的重新加载次数，含接受和拒绝。 |
| `last` | 最近一次完成的尝试；尚无尝试时为 `null`。 |
| `last.applied` | 尝试被拒绝时为 `false`。 |
| `last.configSha256` | 该次尝试读到的内容；无法读取文件时为 `null`。 |
| `last.error` | `null`，或尝试停止的阶段和失败类别。 |

`stage` 为 `read`、`parse`、`prepare`（旧配置仍在服务时的校验和准备）或 `activate`（新配置启动失败，已恢复旧配置）。`kind` 为 `invalid_input`、`invalid_data`、`not_found`、`permission_denied`、`already_exists`、`address_in_use`、`address_not_available`、`timed_out`、`unsupported` 或 `other`。错误消息可能引用配置值，因此只写入日志。

shoes 在打印结束一次尝试的那一行之前就保存状态，因此读取 shoes 输出的程序无需轮询：发送 SIGHUP，等待下列某一行出现，然后读取一次 `GET /configs`。

| 输出行 | 输出流 | 含义 |
| --- | --- | --- |
| `Servers ready` | stdout | 已应用。 |
| `Reload rejected; current servers retained: <error>` | stderr | 在改动运行中的服务器之前就被拒绝。 |
| `Reload rejected; previous servers restored: <error>` | stderr | 新服务器启动失败，已恢复旧服务器。 |
| `Reload rejected; workers unavailable, recovery continues: <error>` | stderr | 在网络恢复期间被拒绝。 |
| `Reload rejected; recovery will retry previous configuration: <error>` | stderr | 在网络恢复期间新服务器启动失败。 |
| `Reload deferred until network recovery: <error>` | stderr | 尚未完成：`attempts` 没有增大。同一次重新加载会再次执行，并以上述某一行结束。 |

这一行只说明一次尝试结束了，并不说明它读了哪些文件，因此要比较哈希。`configSha256` 是该文件的哈希表示已应用；`last.configSha256` 是该哈希且 `applied: false` 表示被拒绝。其他哈希表示这次尝试读到的是旧文件，应等待下一行。重新加载期间到达的信号会合并为随后的一次尝试，因此读取前就被替换的文件永远不会被报告，只需等待最新的一个。对未改变的文件发送 SIGHUP 也是一次新尝试。

状态只在尝试结束后改变，因此不会指向仍可能回滚的候选配置；激活期间 `/proxies` 可能短暂显示候选配置。由文件变化或规则更新触发的自动重新加载同样计数。因[网络恢复](/zh-cn/config/tun/)而推迟的重新加载在完成时计数。进程退出（例如回滚失败后）则不再报告。

<a id="api-behavior"></a>
## 规则集地址范围

shoes 自行下载规则列表，因此用静态路由把地址导入 TUN 的程序无法从文件中读取它们。两个 shoes
专有端点报告每个正在使用的规则集的目标地址：即路由规则引用的本地或远程来源。直接写在规则中的地址
（`ip_cidr`、`masks`）不是规则集，不会列出。两个端点使用与其他端点相同的身份验证。

`GET /shoes/rule-sets` 返回每个规则集及其范围：

```json
{
  "revision": "5f0c2a9d0f1c4e0b8a7d6c5b4a392817",
  "ruleSets": [
    {
      "name": "ads",
      "revision": "0b7d1f3a9c2e4856a1d0e9f8c7b6a594",
      "omitted": 2,
      "ipv4": ["10.0.0.0/24", "203.0.113.7/32"],
      "ipv6": ["2001:db8::/32"]
    }
  ]
}
```

| 字段 | 含义 |
| --- | --- |
| `name` | 来源的[名称](/zh-cn/routing/remote-sources/#日志中的名称)：其 `name`，否则远程来源为 `scheme://host[:port]/...#<8 位十六进制>`，本地来源为其绝对路径。 |
| `code`、`attributes` | 仅在 DAT 来源选择了它们时出现，小写。同一文件可按不同选择出现多次，请按 `name`、`code` 和 `attributes` 匹配。 |
| `revision`（规则集） | 当其 `ipv4`、`ipv6` 或 `omitted` 变化时改变。 |
| `revision`（顶层） | 当任一规则集的 revision 或规则集列表变化时改变。 |
| `ipv4`、`ipv6` | 规则集的目标地址，合并为数量最少的前缀。单个地址为 `/32` 或 `/128`。 |
| `omitted` | 因不只是目标地址而省略的条目：每个域名、后缀、关键字、正则表达式、端口范围和源地址范围，以及每条组合多个条件（例如地址加端口）或取反的规则，各计一次。 |

这些范围是规则集所包含的内容，与使用它的规则如何处理无关：不应用规则集外的 `not`、端口或规则顺序。

`GET /shoes/rule-sets/changes` 是 WebSocket；不升级时为每行一个 JSON 对象的流，与 `/traffic`
相同。打开后立即发送当前列表，此后每当顶层 `revision` 变化时再次发送：列表发生变化的刷新之后，或重新加载之后。
消息不含范围：

```json
{"revision":"5f0c2a9d0f1c4e0b8a7d6c5b4a392817","ruleSets":[{"name":"ads","revision":"0b7d1f3a9c2e4856a1d0e9f8c7b6a594"}]}
```

要跟踪列表，请打开该流；当某条消息的 `revision` 与上次 `GET` 响应的不同时，重新读取
`GET /shoes/rule-sets`。读取和订阅之间不会遗漏变化：第一条消息给出当前 revision。消息报告最新状态，
因此几次快速变化可能合并为一条。连接断开或 shoes 重启后，请重新打开该流。revision 只取决于内容，重启后保持不变。
被拒绝的重新加载不改变任何内容。该流计入 16 个订阅的上限。

这些端点不存储任何范围；每次请求时从已加载的规则中读取。响应上限为 32 MiB。

## 运行状况

`GET /shoes/health` 报告配置本身无法体现的故障：DNS 服务器不应答，以及已下载的规则列表未能保存。
它是 WebSocket；不升级时为每行一个 JSON 对象的流，与 `/traffic` 相同，认证方式也相同。
打开后立即发送当前状态，此后每次状态转换发送一条消息。没有变化时不发送任何内容：

```json
{"dns":[],"ruleCache":[]}
{"dns":[{"name":"main","error":"timed_out"}],"ruleCache":[]}
{"dns":[],"ruleCache":[]}
```

| 字段 | 含义 |
| --- | --- |
| `dns` | 所有服务器均不应答的 [DNS 组](/zh-cn/dns/configuration/)，以 `dns_group` 名称标识。直接写在服务器或 TUN 条目中的 DNS 服务器组成名为 `__inline_dns_<n>` 的组。 |
| `ruleCache` | 当前内容在内存中但不在 `rule_cache_dir` 中的远程规则集，以其[名称](/zh-cn/routing/remote-sources/#日志中的名称)标识。 |
| `error` | 首次失败的类型：[重新加载错误](#重新加载状态)的 `kind`，或 `connection_refused`、`connection_lost`、`network_unreachable`、`host_unreachable`、`storage_full`、`read_only_filesystem`。错误消息可能引用 URL，因此只写入日志。 |

状态来自 shoes 本来就要发出的查询；它不会自行发送查询，因此空闲的组保持上次的状态：

- 当一个查询在超时时间内未从组内任何服务器得到应答，且自该查询开始后没有其他查询得到应答时，该组视为故障。
- 收到第一个应答后即恢复。任何 DNS 响应都算应答，包括针对某个名称的 NXDOMAIN 和 SERVFAIL；来自缓存的结果不算。
- 因被丢弃或期限更短而在超时之前结束的查询，或触及 shoes 自身限制的查询，两者都不算。
- 通过 `system` 的查询失败时，无法与名称不存在区分，因此不会报告故障。没有 `dns_servers` 的组不受监视。

每次下载后都会重试保存，无论内容是否变化。重新加载会保留这两种状态。消息报告最新状态，因此几次快速变化可能合并为一条。
连接断开或 shoes 重启后，请重新打开该流。该流计入 16 个订阅的上限。

## API行为

支持的端点：`/version`、只读 `/configs`、`/proxies`、`/group`、选择器 PUT、节点/组 `/delay`、只读 `/rules`、`/connections` 快照和 DELETE 取消，以及 WebSocket/NDJSON `/traffic`、`/memory` 和 `/logs`。提供者集合返回`{"providers":{}}`。流量计数器测量出站应用程序负载，而不是标头、填充或重传。排除探针、内部DNS/承载层流量以及未经身份验证的伪装/后备转发；合成假 DNS 答案和 ICMP 不表示为连接。连接速度由仪表板从连续的字节计数器得出。过程/GeoIP 数据不是捏造的。

连接的 `rule` 给出匹配的规则及其流量去向，例如 `{"domain_suffix":["example.com"]} => outbound`。它与该规则在 `/rules` 中的 `type` 相同，`rulePayload` 则与其 `payload` 相同，后者还包含入站、作用域和完整条件（最多 4 KiB）。为保持简短，`rule` 对较长的列表只保留前三个值，条件最多 256 字节，因此仅在此之外有差异的规则会显示相同的名称。

`metadata.host` 是请求的主机名或由假 IP 还原的主机名。若连接的目标只是一个地址，而检查得到了名称，则此处显示该嗅探名称；`sniffHost` 始终保存嗅探到的名称，`destinationIP` 保存地址。

Clash API 条目（`clash_api_address` 或 `clash_api_path`）上的可选 `connection_notes: true` 通过 HTTP 和 WebSocket 将设置注释添加到活动 `/connections` 对象。默认为 false；更改它需要重新启动。如果任何控制器启用它，所有控制器都会公开注释。在 zashboard 中，打开连接的详细信息并选择 **Raw** 以检查 `notes`（`elapsedUs`、`phase`、`text`）及其现有的生成、目标、选定的链和规则元数据。

注释描述了准备、路由选择、入站解析器调用和出站设置。它们是尽力而为的：拒绝/失败的设置和关闭的连接没有保留的历史记录或单独的调试端点。仪表板可能会保留以前采样的连接，但可能会错过短暂的连接。 DNS 注释涵盖现有路由/拨号呼叫边界，而不是解析器缓存/上游内部结构或远程 DNS。未观察到初始 UDP 预检查和本地 DNS 处理。注释包含主机名和地址，而不包含有效负载、凭据或错误消息；错误仅使用其类型。它们可能会泄露 API 未公开的出站代理服务器主机名和 IP 地址。

最多 256 个连接（包括挂起的设置）同时收集注释。每个缓冲区保存 32 个事件，每个事件最多包含 128 个 UTF-8 字节文本，以及读取时的溢出摘要。当所有插槽都被占用时，新连接会跳过音符。每个缓冲区最多保留 8 KiB，总计 2 MiB，不包括分配器/RSS 开销和快照副本/JSON。当最后一个读取器完成时，关闭或放弃连接会释放其缓冲区。预算在重新加载之间共享。禁用注释后，不会分配任何注释缓冲区或解析器包装器。启用后，注释会添加设置工作和快照复制/序列化：即使没有订阅者，控制器也会每秒采样； HTTP 请求和自定义间隔 WebSocket 订阅可以请求其他快照。

延迟测试通过实际出站发送 HTTP HEAD，验证 HTTPS 证书，并且从不遵循重定向。叶子测试是独立的，而不是对包含该叶子的每个链进行测试。未使用的 WireGuard 节点保持不活动状态，并且在被转发或 DNS 规则引用之前无法探测。直接探测目标不能是环回、链路本地、未指定、多播或合成假 IP 地址。远程代理可能会以不同的方式解析名称：这是经过身份验证的管理网络访问，而不是用于不受信任的用户的 API。

兼容性目标是 zashboard 修订版 `6225aac84439425ae4f4493437b110a314753436`，而不是完整的 Mihomo 奇偶校验。仅提供规则模式，不提供合成 `GLOBAL`。在仪表板后端设置中使用 `disableUpgradeCore=1`。不受支持的控件仍然可见：配置编辑、API 重新加载/重启、升级、提供程序更新、规则禁用、DNS/缓存维护和仪表板存储同步返回显式错误，绝不假装成功。不包括 UI 下载/托管。控制器/缓存条目被 FFI 拒绝。

请参阅[完整示例](/zh-cn/examples/clash_api/)。控制器连接共享限制为 64 个，订阅 16 个，探测 16 个，绑定套接字 16 个。请求头必须在接受或前面的响应后 15 秒内完成；普通请求机构有 10 秒的截止时间和 64 KiB 的限制。已建立的订阅不受标头空闲到期的影响，并且具有有限的队列/写入截止时间。响应大小限制为 32 MiB。超大连接快照关闭其 WebSocket，代码为 1009，原因为 `response exceeds 32 MiB`；跟踪将继续，而不会截断连接列表。配置控制器、`cache_file_path` 或任何选择器/url 测试组可启用目录及其 16,384 个节点限制。名称必须非空、唯一、最多 256 个字节，并且不包含控制字符。 `DIRECT`、`REJECT` 和 `GLOBAL` 保留。配置准备拒绝大于 32 MiB 的 `/rules` 或基本 `/proxies` 响应。组延迟请求支持最多 1,024 个直接成员。
