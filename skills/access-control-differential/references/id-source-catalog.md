# 对象标识来源与可预测性目录

derived_from: swisskyrepo/PayloadsAllTheThings@08ea40e77db3f42ef8f20c65196f3936a19b6c86
Source: OWASP Web Security Testing Guide v5 (CC-BY-SA-4.0) — 本文件为衍生整理，同样以 CC-BY-SA-4.0 提供
kb: `kb/upstream/patt/Insecure Direct Object References/README.md`

## 标识从哪来

- 自有对象响应里的 `id`、`uuid`、`slug`、`file`、`invoice_no`。
- 列表与导出接口：`/api/orders?limit=50` 一次给出成批他人可疑 id。
- 分享链接、邀请链接、邮件模板、通知中心里的跳转参数。
- 前端 bundle 与 sourcemap 里的示例值、测试常量、注释残留。
- 枚举：递增数字、时间戳、自增主键；弱随机：UUIDv1（含时间与网卡位，可按时间推断）、MongoDB ObjectId（秒级时间 + 机器码 + 进程 + 计数器）。
- 编码层：base64、base32、hex、JWT 内 `sub`、签名后的短链、哈希后的文件路径。

## 常见位置

path 段、query 参数、JSON body 顶层与嵌套键、form 字段、multipart、cookie、`X-Object-Id` 一类自定义头、GraphQL variables、分页 `filter[id]`/`sort`、导出任务参数、异步任务回调参数。

## 编码与变形

十进制 `1002`、十六进制 `0x3ea`、前导零 `01002`、负数 `-1002`、科学计数法、字符串包数字、数组 `[1002]`、`1002%00`、UUID 大小写、base64 补位差异、`1002.0`、JSON 数字与字符串混用。同一后端常只校验其中一种形态。

## 弱标识信号

- 连续自增：删掉一个 id 后相邻 id 仍存在，说明可遍历。
- 通配：`*`、`%`、`.`、`_` 替代 id 时返回全量。
- 批量：`ids=1,2,3`、`ids[]=1&ids[]=2` 缺逐条归属校验。
- 间接引用：`file=../../etc/passwd`、`path=` 与 id 共用同一取数函数。
- 软删与归档：`status=deleted` 的对象仍可按 id 读取。

## 验证要点

替换后必须对比「自有基线」与「他人对象」的字段集合差异，而不是比较响应长度；写类要由被越权方会话复验副作用。标识可预测只是入口，是否越权由服务端归属校验决定，二者不可混为一谈。
