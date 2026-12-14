# hookplane — 设计说明

## 判定边界

- Hooks are grouped by event name; every command is audited independently with its event as context.
- Remote loader = fetch piped to interpreter, matching the AI Hulud open-folder-to-loader pattern.
- Secret reads (id_rsa, .env, API_KEY) are elevated because the hook runs with the developer's privileges.
- Error suppression is a separate medium signal — it does not require a loader to be suspicious.

## 证据模型

每条 Finding 固定字段：source、line、rule、title、severity、why、evidence。
evidence 是原始输入行的截断副本（≤200 字符），保证结论可回到输入复核。

## 一致性契约

render_text 与 render_json 只消费同一个 Report 对象；规则选择、排序、严重度过滤
全部在 audit 阶段完成。格式化函数禁止二次筛选。

## 静默可见

零 finding 时必须写一条 note。输入解析失败写 errors。
