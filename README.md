# Halo OAuth 注册门禁与登录插件

为 [Halo](https://halo.run) 博客的**注册入口**加一道 OAuth 2.0 授权码门禁：用户必须先完成 OAuth 授权，
才被允许提交注册表单；插件同时维护「OAuth 账户 ↔ Halo 用户」对照表，并保证**一个 OAuth 账户只能注册一个博客账号**。
此外还提供**用户中心自助绑定/解绑**和**已绑定账号一键登录**。

- 支持任意标准 **OAuth 2.0 / OIDC** 服务端（默认预置 [NM Account](https://github.com/NanmoWeb/nm-account)，
  也可配置 Keycloak、Authentik、Logto、GitHub 类接口等）
- 预置账号站仓库：<https://github.com/NanmoWeb/nm-account>
- 适配 Halo：**`2.26+`**（`plugin.yaml` 的 `requires` 为 `>=2.26.0`，开发与验证基于 Halo Pro 2.27；
  2.26 以下因不支持 UC ESM 页签扩展点而不支持）

---

## 功能

| 能力 | 说明 |
|---|---|
| 注册门禁 | 访问注册页（默认 `/signup`、`/register`、`/uc/register`）且无有效票据时，强制 302 到 OAuth 授权端点 |
| 回调换票 | 回调处校验唯一性 → 用 `code` 换令牌 → 拉取 userinfo → 签发 10 分钟票据 Cookie（`oauth_register_ticket`） |
| 唯一性校验 | 已绑定过的 OAuth 账户**在回调处**即被拦截并跳转提示页，不进入表单 |
| 用户中心绑定 | `/uc/profile` 新增「账号站绑定」页签（前端扩展点 `uc:user:profile:tabs:create`）：未绑定显示「立即绑定」，已绑定显示 OAuth 账号、姓名、时间并提供「解除绑定」 |
| OAuth 一键登录 | 访问 `/oauth-login`（路径可配）→ OAuth 授权 → 查对照表，命中即建立 Halo 会话登录；未命中提示「尚未注册」 |
| 身份提供方集成 | 插件启动时自动向 Halo 注册 `AuthProvider`（`nm-account`），用户中心「身份认证」可识别；停用插件时自动清理 |
| 账号对照表 | 记录 Halo 用户名、OAuth 用户名（主键）、OAuth 用户 ID（字符串，兼容 OIDC `sub`）、姓名（仅展示）、绑定时间 |
| 控制台管理页 | 「工具 → OAuth 注册对照表」：查看绑定关系、手动绑定历史账号 |
| 动态回调 | 开启 `dynamicRedirect` 时按请求的 `scheme://X-Forwarded-Host` 生成 `redirect_uri`，兼容多入口访问 |

---

## 工作原理

```
浏览器 ──GET /signup──> 门禁过滤器
                          │ 无票据
                          ├── 302 → 授权端点（authorizeUrl，带 state）
   账号站登录+授权 ────────> 302 → /apis/oauth-register.api.halo.run/v1alpha1/callback?code=…
                          │
                          ├─ 查对照表：该 OAuth 账户已绑定？──是──> 提示已注册/已绑定
                          │ 否
                          ├─ POST 令牌端点（tokenUrl）换 access_token
                          ├─ GET  用户信息端点（userinfoUrl）取身份（按字段链提取）
                          ├─ 签发票据（Cookie oauth_register_ticket，10 分钟）
                          └─ 303 → 注册页
浏览器 ──GET /signup（带票据）──> 放行渲染注册表单
浏览器 ──POST 注册接口────────> 对比注册前后 Halo 用户列表，出现新用户即视为成功，
                                写入对照表并作废票据

浏览器 ──GET /oauth-login────> 302 授权端点（state 标记 login|落地路径）
                          │
                          ├─ 按用户名查对照表（用户 ID 兜底）
                          │   命中 → 用 Halo ReactiveUserDetailsService 构造权限写会话 → 303 落地页
                          │   未命中 → 渲染 /oauth-login-result「尚未注册」提示页
```

对照关系以 **OAuth 用户名**为主键（姓名会重名，部分 userinfo 不含数字 ID）；
登录与注册的唯一性校验都按用户名匹配，用户 ID（`oauthUserId`）仅作兜底。

两个有意为之的实现细节：

1. **提交阶段完全不读请求体**。Halo 上游插件（验证码等）会消费请求体，一旦包装/读取就会导致表单字段为空、
   CSRF 校验失败。因此注册是否成功改为「注册前后 Halo 用户列表是否新增」判定，不依赖响应码。
2. **拒绝分支必须显式分支**。Reactor 里若写成 `.flatMap(拒绝).switchIfEmpty(放行)`，拒绝返回的 `Mono<Void>`
   是空流，会被 `switchIfEmpty` 当成「没有命中」继续执行。同理，`flatMap` 分支返回 `Mono<Void>` 时也不能接
   `switchIfEmpty` 判断「未找到记录」，需用 `thenReturn(true/false)` 显式标记（本插件已按此处理）。

---

## 安装与构建

1. 构建（JDK 21）：

   ```bash
   export JAVA_HOME=/path/to/jdk-21
   ./gradlew build
   # 产物：build/libs/halo-plugin-oauth-register-1.1.0.jar
   ```

2. 在 Halo 控制台「插件 → 安装」上传该 jar（或放入 `~/.halo2/plugins/` 后重启 Halo）。
   **手动替换 jar 升级时请保持服务器上原有文件名不变**（直接覆盖原文件）：Halo 会在 Plugin CRD 的
   `plugin.halo.run/plugin-path` 注解里记录文件名，改名而不更新该记录会导致启动时报
   `Cannot find plugin file ... InvalidPluginPath` 并跳过加载。

3. 启用插件，进入 **后台 → 插件 → OAuth 注册门禁（oauth-register）→ 设置** 填写配置（见下节）。

4. 在 OAuth 服务端为该应用（`clientId`）登记回调地址（**必须与插件生成的 `redirect_uri` 完全一致**）：

   - 若开启 `dynamicRedirect`（回调地址跟随访问域名）：登记所有访问入口域名下的回调地址，形如
     `https://nmkangaroo.top/apis/oauth-register.api.halo.run/v1alpha1/callback`、
     `https://c7.example.com:2907/apis/oauth-register.api.halo.run/v1alpha1/callback`。
   - 若关闭 `dynamicRedirect`：登记「OAuth 回调地址（`redirectUri`）」里填写的固定 URL。

> 回调地址、`client_id`、密钥三者任一不一致，都会在授权阶段失败（例如 NM Account 提示「无法识别这个应用」）。

---

## 插件配置说明（设置页全部字段）

所有字段都在同一个分组 `general`（ConfigMap 为插件设置对应的 ConfigMap 的 `general` 键）。

### 1. 基础与 OAuth 服务端

| 配置项（key） | 默认值 | 说明 |
|---|---|---|
| 启用 OAuth 注册门禁 `enabled` | `true` | 关闭时不拦截注册，门禁失效（登录/绑定接口逻辑不受影响） |
| OAuth 服务端地址 `authServerUrl` | `https://user.nmkangaroo.top` | Issuer / Base URL，支持带路径的 realm（如 `https://keycloak.example.com/realms/myrealm`），不带末尾斜杠 |
| OAuth Client ID `clientId` | `halo` | OAuth 服务端登记的客户端 ID |
| OAuth Client Secret `clientSecret` | 空（必填） | OAuth 服务端为该客户端配置的密钥 |

### 2. 端点、认证方式与用户信息映射（接入非默认服务端时重点看）

| 配置项（key） | 默认值 | 说明 |
|---|---|---|
| 授权端点 `authorizeUrl` | 空 | 留空用 `{authServerUrl}/oauth/authorize`（开启自动发现时用发现文档）；支持完整 `https://` URL 或 `/` 开头的相对路径 |
| 令牌端点 `tokenUrl` | 空 | 留空用 `{authServerUrl}/oauth/token`（同上） |
| 用户信息端点 `userinfoUrl` | 空 | 留空用 `{authServerUrl}/oauth/userinfo`（同上） |
| 开启 OIDC 自动发现 `autoDiscovery` | `false` | 开启后，未显式填写的端点从 `{authServerUrl}/.well-known/openid-configuration` 获取（结果缓存 10 分钟，显式配置优先） |
| 授权范围 `scope` | `read` | 多个范围用空格分隔。NM Account 用 `read`；标准 OIDC 常填 `openid profile` 或 `openid profile email` |
| 客户端令牌认证方式 `tokenAuthMethod` | `client_secret_post` | 可选 `client_secret_basic`（HTTP Basic 头传递 client_id/secret，按 RFC 6749 §2.3.1 编码） |
| 用户唯一标识字段 `userIdField` | `id,sub` | 用户信息 JSON 的字段链，逗号分隔按顺序回退，支持 `a.b` 嵌套；兼容字符串 `sub` |
| 用户名字段 `usernameField` | `username,preferred_username,login,email` | 同上；纯 OIDC 常用 `preferred_username`，GitHub 用 `login` |
| 姓名/显示名字段 `realNameField` | `real_name,name,nickname` | 同上；清空表示不取姓名（可为 null） |

> 注意：插件目前通过 `Authorization: Bearer <access_token>` 请求 userinfo，不解析 ID Token；
> 因此要求 OAuth 服务端提供标准 userinfo 接口（纯 OIDC 服务端需让 `scope` 包含 `openid` 且 userinfo 返回用户名 claim）。

### 3. 回调与注册页

| 配置项（key） | 默认值 | 说明 |
|---|---|---|
| OAuth 回调地址（固定） `redirectUri` | `https://nmkangaroo.top/apis/oauth-register.api.halo.run/v1alpha1/callback` | 仅当关闭「回调地址跟随访问域名」时生效 |
| 回调地址跟随访问域名 `dynamicRedirect` | `true` | 开启后按当前访问入口自动生成 `redirect_uri`，忽略上面的固定回调地址 |
| 注册页面路径 `registrationPagePatterns` | `/signup` `/register` `/uc/register` | Ant 风格，逐行一个（默认值始终并入，写额外路径即可追加） |
| 注册提交 API 路径 `registrationApiPatterns` | `/signup` 等 4 条 | Ant 风格，逐行一个（同上） |
| 验证通过后回跳提示参数 `gateMessage` | `已通过 OAuth 身份验证，请完成注册` | 验证通过跳回注册页时附带提示（配合 `verified=1` 参数，主题可自行展示） |

### 4. OAuth 登录入口

| 配置项（key） | 默认值 | 说明 |
|---|---|---|
| 开放 OAuth 登录入口 `enableLogin` | `true` | 开启后可走 OAuth 一键登录（只登录已绑定账号，不自动建号） |
| 登录入口路径 `loginPath` | `/oauth-login` | 可放到主题登录页按钮的链接里（主题未改造时也可直接访问该 URL） |
| 登录成功后落地路径 `loginSuccessPath` | `/uc` | 仅允许 `/` 开头的站内相对路径（如 `/uc`、`/`），防开放重定向 |

---

## 常见服务端配置示例

### NM Account（默认，零改动）
- `authServerUrl` = `https://user.nmkangaroo.top`，端点全留空，`scope=read`，`tokenAuthMethod=client_secret_post`，字段映射保持默认。
- 客户端登记：`client_id=halo`，`redirect_uri` 按上面第 4 步登记到账号站 `oauth_client` 表。

### 标准 OIDC 服务端（Keycloak / Authentik / Logto 等）
- `authServerUrl` = Issuer 地址（如 `https://idp.example.com/realms/blog`）
- 开启 `autoDiscovery = true`（或手动把 `authorizeUrl` / `tokenUrl` / `userinfoUrl` 填上）
- `scope` = `openid profile`（需要邮箱再补 `email`）
- `tokenAuthMethod`：客户端机密认证为 `Client Secret Basic` 时选 `client_secret_basic`，为 `Client Secret Post` 时保持默认
- 字段映射默认已兼容 OIDC（`sub` / `preferred_username` / `name`），一般无需改

## 用户中心绑定接口与鉴权

| 路径 | 说明 |
|---|---|
| `GET /apis/oauth-register.api.halo.run/v1alpha1/binding/me` | 当前登录用户的绑定状态（服务端会话判定） |
| `GET /oauth-bind` | 发起绑定：302 跳转授权端点，state 里只放**一次性 token** |
| `GET /oauth-unbind` | 解除**当前用户**的绑定（同时删 OAuthBinding 与 UserConnection） |
| `GET /oauth-bind/complete?token=...` | OAuth 回调后的落库：token 由服务端签发，校验会话用户与 token 目标用户一致后才写入 |

鉴权要点：接口不接受任何 userId/username 参数；回调先换身份暂存到一次性 token（WebFilter 内读不到会话），
再由 RouterFunction 端点读取会话用户比对落库；已绑定时页面不渲染绑定入口，接口层也会拒绝重复绑定（跳 `?bind=bound`）。
端点鉴权必须排除 `AnonymousAuthenticationToken`（匿名认证的 `isAuthenticated()` 也是 true）。

## 升级与打包注意

- UC 页签依赖 Halo **2.26+** 的 ESM UI 插件机制：jar 内必须带 `ui/main.<hash>.js` + `ui/assets/*` + `ui/ui-plugin.json`
  （由 `@halo-dev/ui-plugin-bundler-kit` 产出，见根目录 `build.gradle` 的 `processUiResources`），否则 Halo 会判成 `legacy`，UC 不加载。
- 前端 `spec.requires`（plugin.yaml）需保持 `>=2.26.0`：bundler-kit 按它自动决定输出 ESM 还是 IIFE。
- 手动替换线上 jar 时保留原文件名覆盖（见安装一节），不要在 plugins 目录同时放两份 jar。

## 构建与目录

```
build.gradle                         # Halo 插件打包（含 ui/dist → ui/ ESM 布局复制）
src/main/java/run/halo/oauthregister/
  OAuthRegisterPlugin.java           # 插件入口、Scheme 与索引注册
  config/OAuthRegisterSettings.java  # 配置项与端点/字段链解析
  endpoint/BindingEndpoint.java      # 用户中心绑定/解绑 RouterFunction 端点
  filter/OAuthRegisterFilter.java    # 注册门禁 + 回调 + 提交拦截 + 登录 + 提示页
  filter/BindingAdminFilter.java     # 管理接口与兼容页
  service/OAuthClientService.java    # 通用 OAuth2/OIDC authorize / token / userinfo / discovery
  service/OAuthBindingService.java   # 对照表 CRUD 与唯一性校验（listAll + 过滤，不依赖索引）
  service/OAuthTicketService.java    # 票据签发/校验/作废
  service/HaloSessionLoginService.java # 建立 Halo 会话（复用 ReactiveUserDetailsService 权限）
  service/PendingBindService.java    # 绑定一次性 token 与身份暂存
  service/UserConnectionService.java # 同步 Halo UserConnection（身份认证页可见）
  service/AuthProviderRegistrar.java # 注册/清理 Halo AuthProvider
  extension/OAuthBinding.java        # 自定义 Extension（存 extensions 表）
ui/src/views/BindingsView.vue        # 控制台「工具 → OAuth 注册对照表」
ui/src/views/OAuthBindingTab.vue     # UC「账号站绑定」页签组件
src/test/java/.../OAuthClientServiceTest.java # OAuth 端点/认证方式/字段映射/discovery 单测
```

CI：`.github/workflows/ci.yml`（JDK 21 + Gradle，构建含控制台与 UC 前端 ESM 包的插件 jar）。
