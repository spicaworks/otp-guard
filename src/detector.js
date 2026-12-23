/**
 * OTP Guard 核心检测与打分引擎（纯本地运行，兼容浏览器内容脚本与 Node.js 测试环境）。
 */
(function (rootFactory) {
  const api = rootFactory();
  globalThis.OtpGuardDetector = api;
  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
  }
})(function () {
  'use strict';

  const NON_TEXT_INPUT_TYPES = new Set([
    'hidden',
    'submit',
    'button',
    'reset',
    'image',
    'checkbox',
    'radio',
    'file',
    'range',
    'color',
    'date',
    'datetime-local',
    'month',
    'week',
    'time',
    'email',
    'url'
  ]);

  // 高置信度中文 OTP / 验证码关键词
  const OTP_EXPLICIT_ZH_RE =
    /验证码|校验码|短信码|动态码|动态口令|动态密码|一次性密码|一次性验证码|短信动态密码|手机动态密码|临时密码|手机验证码|邮箱验证码|图形验证码|图片验证码|图文验证码|安全验证码|谷歌验证|身份验证器|两步验证|双重验证|二步验证|口令码/;

  // 图形验证码特征词
  const CAPTCHA_HINT_ZH_RE =
    /图形验证码|图片验证码|图文验证码|图形校验码|图文校验码|看不清|换一张|点击刷新验证码|刷新验证码/;
  const CAPTCHA_HINT_EN_RE =
    /\b(?:captcha|kaptcha|img\s*code|imgcode|pic\s*code|piccode)\b/i;

  // 高置信度英文 OTP 关键词（在 splitCamelAndTokens 拆分后做词边界匹配）
  const OTP_EXPLICIT_EN_RE =
    /\b(?:otp|totp|hotp|mfa|2\s*fa|vcode|smscode|sms\s+code|email\s+code|emailcode|mail\s+code|mailcode|phone\s+code|phonecode|mobile\s+code|mobilecode|verify\s+code|verifycode|verification\s+code|verificationcode|auth\s+code|authcode|security\s+code|securitycode|captcha|kaptcha|check\s+code|checkcode|one\s+time\s+code|onetimecode|one\s+time\s+password|onetimepassword|one\s+time\s+pass|dynamic\s+code|dynamiccode|dynamic\s+password|dynamicpassword|img\s+code|imgcode|pic\s+code|piccode|yzm|jym)\b/i;

  // 绝对不可误判或转明文的强支付/登录密码词
  const HARD_PASSWORD_ZH_RE =
    /支付密码|交易密码|资金密码|取款密码|提现密码|二级密码|开机密码|锁屏密码|独立密码|登录密码|登陆密码|账户密码|账号密码|用户密码|原密码|旧密码|新密码|确认密码|重复密码|设置密码|修改密码/;
  const HARD_PASSWORD_EN_RE =
    /\b(?:pay\s*pin|payment\s*pin|trade\s*pin|fund\s*pin|pay\s*password|payment\s*password|trade\s*password|fund\s*password|login\s*password|account\s*password|old\s*password|new\s*password|confirm\s*password|repeat\s*password|set\s*password)\b/i;

  // 通用强负排斥词（当自身核心属性未命中明确 OTP 词时触发排除）
  const NEGATIVE_ZH_RE =
    /登录密码|登陆密码|账户密码|账号密码|用户密码|输入密码|原密码|旧密码|新密码|确认密码|重复密码|设置密码|修改密码|支付密码|交易密码|资金密码|取款密码|提现密码|安全密码|二级密码|开机密码|锁屏密码|独立密码|密保|密码|手机号|手机号码|电话|邮箱|电子邮箱|用户名|账号|帐号|昵称|身份证|银行卡|卡号|有效期|安全码|金额|搜索|邀请码|推荐码|优惠码|兑换码|激活码|邮编|邮政编码|区号/;

  const NEGATIVE_EN_RE =
    /\b(?:password|passwd|passphrase|pwd|pay\s*pin|payment\s*pin|trade\s*pin|fund\s*pin|secret|phone|mobile|telephone|tel|email|mail|username|user\s*name|account|acct|nickname|nick\s*name|idcard|id\s*card|card\s*number|card\s*no|cvv|cvc|amount|search|query|invite|referral|coupon|promo|voucher|redeem|zipcode|zip\s*code|postal|area\s*code|country\s*code|barcode)\b/i;

  // 显式非 OTP 的 autocomplete 值
  const NEGATIVE_AUTOCOMPLETE_RE =
    /^(?:username|tel|tel-national|email|cc-number|cc-exp|cc-csc|postal-code|bday|street-address|name|given-name|family-name)$/i;

  // 分格输入容器禁止关联的负向场景
  const SPLIT_NEGATIVE_ZH_RE =
    /支付密码|交易密码|资金密码|取款密码|提现密码|安全密码|银行卡|卡号|身份证|出生日期|日期|ip地址/i;
  const SPLIT_NEGATIVE_EN_RE =
    /\b(?:pay\s*pin|payment\s*pin|trade\s*pin|pay\s*password|payment\s*password|card\s*number|birthday|birth\s*date|ip\s*address)\b/i;

  // 邻近发送验证码按钮文案
  const SEND_CODE_BTN_ZH_RE =
    /获取验证码|发送验证码|重新发送|重发验证码|获取动态码|发送动态码|获取短信|发送短信|获取邮箱码|发送校验码|重新获取/;
  const SEND_CODE_BTN_EN_RE =
    /\b(?:send\s*code|get\s*code|resend|send\s*otp|get\s*otp|send\s*sms|send\s*verification)\b/i;
  const COUNTDOWN_BTN_RE = /\d+\s*(?:s|秒)\s*后?\s*(?:重[新发取]|可重发)/i;

  // 弱信号泛词
  const WEAK_GENERIC_CODE_EXACT_RE =
    /^(?:code|verify|verification|v_?code|auth|token|pin_?code|seccode)$/i;
  const WEAK_GENERIC_CODE_TOKEN_RE = /\b(?:code|verify|token)\b/i;
  const NUMERIC_OTP_PATTERN_RE =
    /(?:\\d|\[0-9\])\{(?:4|5|6|7|8)(?:,(?:4|5|6|7|8)?)?\}|\^\s*\[0-9\]\{4,8\}\s*\$/;

  function getAttr(el, name) {
    if (!el) return '';
    if (typeof el.getAttribute === 'function') {
      const val = el.getAttribute(name);
      if (val !== null && val !== undefined) return String(val);
    }
    const prop = el[name];
    return prop !== null && prop !== undefined ? String(prop) : '';
  }

  function getTagName(el) {
    return el && el.tagName ? String(el.tagName).toUpperCase() : '';
  }

  function getChildren(el) {
    if (!el || !el.children) return [];
    return Array.from(el.children);
  }

  function getElementText(el) {
    if (!el) return '';
    if (typeof el.innerText === 'string' && el.innerText.trim()) {
      return el.innerText;
    }
    if (typeof el.textContent === 'string') {
      return el.textContent;
    }
    return '';
  }

  /**
   * 拆分驼峰与下划线/短横线分隔词，输出规范化小写检索串。
   */
  function splitCamelAndTokens(str) {
    if (!str) return '';
    return String(str)
      .replace(/([a-z])([A-Z])/g, '$1 $2')
      .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
      .replace(/[_\-./:\\[\]()]+/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .toLowerCase();
  }

  function hasExplicitOtpKeyword(rawText) {
    if (!rawText) return false;
    if (OTP_EXPLICIT_ZH_RE.test(rawText)) return true;
    const tokenized = splitCamelAndTokens(rawText);
    return OTP_EXPLICIT_EN_RE.test(tokenized);
  }

  function hasCaptchaKeyword(rawText) {
    if (!rawText) return false;
    if (CAPTCHA_HINT_ZH_RE.test(rawText)) return true;
    const tokenized = splitCamelAndTokens(rawText);
    return CAPTCHA_HINT_EN_RE.test(tokenized);
  }

  function hasHardPasswordKeyword(rawText) {
    if (!rawText) return false;
    if (HARD_PASSWORD_ZH_RE.test(rawText)) return true;
    const tokenized = splitCamelAndTokens(rawText);
    return HARD_PASSWORD_EN_RE.test(tokenized);
  }

  const OTP_COMPOUND_PASSWORD_ZH_RE =
    /一次性密码|一次性验证码|短信动态密码|手机动态密码|动态密码|临时密码/g;
  const OTP_COMPOUND_PASSWORD_EN_RE =
    /\b(?:one\s*time\s*password|onetimepassword|dynamic\s*password|dynamicpassword)\b/gi;

  function hasNegativeKeyword(rawText) {
    if (!rawText) return false;
    const strippedZh = String(rawText).replace(OTP_COMPOUND_PASSWORD_ZH_RE, ' ');
    if (NEGATIVE_ZH_RE.test(strippedZh)) return true;
    const tokenized = splitCamelAndTokens(strippedZh).replace(
      OTP_COMPOUND_PASSWORD_EN_RE,
      ' '
    );
    return NEGATIVE_EN_RE.test(tokenized);
  }

  function isCandidateInput(input) {
    if (!input || getTagName(input) !== 'INPUT') return false;
    const type = String(getAttr(input, 'type') || input.type || 'text')
      .trim()
      .toLowerCase();
    if (NON_TEXT_INPUT_TYPES.has(type)) return false;
    if (input.disabled) return false;

    // 在真实浏览器环境下跳过明确隐藏且非定位隐藏的元素
    if (typeof globalThis.getComputedStyle === 'function') {
      try {
        const style = globalThis.getComputedStyle(input);
        if (
          style &&
          (style.display === 'none' || style.visibility === 'hidden')
        ) {
          return false;
        }
      } catch (_err) {
        // 忽略跨上下文或桩对象异常
      }
    }
    return true;
  }

  /**
   * 递归收集 root（含 open Shadow DOM）中所有元素，并支持按谓词过滤。
   */
  function collectElementsDeep(root, predicate) {
    const result = [];
    const visited = new Set();

    function walk(node) {
      if (!node || visited.has(node)) return;
      visited.add(node);

      if (node.nodeType === 1 || getTagName(node)) {
        if (!predicate || predicate(node)) {
          result.push(node);
        }
        if (node.shadowRoot) {
          walk(node.shadowRoot);
        }
      }

      const kids = getChildren(node);
      for (let i = 0; i < kids.length; i++) {
        walk(kids[i]);
      }
    }

    walk(root);
    return result;
  }

  function collectInputsDeep(root) {
    if (!root) return [];
    return collectElementsDeep(root, (el) => getTagName(el) === 'INPUT');
  }

  function findRootContainer(el) {
    if (!el) return null;
    if (typeof el.getRootNode === 'function') {
      const rn = el.getRootNode();
      if (rn) return rn;
    }
    let cur = el;
    while (cur.parentElement || cur.parentNode) {
      cur = cur.parentElement || cur.parentNode;
    }
    return cur;
  }

  function findAncestorLabel(input) {
    let cur = input.parentElement;
    let depth = 0;
    while (cur && depth < 5) {
      if (getTagName(cur) === 'LABEL') return cur;
      cur = cur.parentElement;
      depth++;
    }
    return null;
  }

  function collectAssociatedLabelText(input) {
    const parts = [];
    const seen = new Set();
    const pushText = (el) => {
      if (!el || seen.has(el)) return;
      seen.add(el);
      const t = getElementText(el).trim();
      if (t) parts.push(t);
    };

    const ancestorLabel = findAncestorLabel(input);
    if (ancestorLabel) pushText(ancestorLabel);

    const root = findRootContainer(input);
    const id = getAttr(input, 'id').trim();
    if (id && root) {
      const labels = collectElementsDeep(
        root,
        (el) => getTagName(el) === 'LABEL' && getAttr(el, 'for').trim() === id
      );
      for (let i = 0; i < labels.length; i++) {
        pushText(labels[i]);
      }
    }

    const labelledBy = getAttr(input, 'aria-labelledby').trim();
    if (labelledBy && root) {
      const ids = labelledBy.split(/\s+/);
      const idSet = new Set(ids);
      const targets = collectElementsDeep(root, (el) =>
        idSet.has(getAttr(el, 'id').trim())
      );
      for (let i = 0; i < targets.length; i++) {
        pushText(targets[i]);
      }
    }

    return parts.join(' ').replace(/\s+/g, ' ').trim();
  }

  function isActionableButton(el) {
    const tag = getTagName(el);
    if (tag === 'BUTTON') return true;
    if (tag === 'A') return true;
    if (tag === 'INPUT') {
      const t = String(getAttr(el, 'type') || el.type || '').toLowerCase();
      return t === 'button' || t === 'submit';
    }
    const role = getAttr(el, 'role').toLowerCase();
    return role === 'button';
  }

  function parsePositiveIntAttr(input, attrName) {
    const raw = getAttr(input, attrName);
    if (raw === '' || raw === null || raw === undefined) {
      const prop = input[attrName];
      if (typeof prop === 'number' && prop > 0 && prop < 100000) return prop;
      return null;
    }
    const n = Number.parseInt(raw, 10);
    return Number.isFinite(n) && n > 0 ? n : null;
  }

  /**
   * 检查输入框紧邻作用域（向上最多 3 层）内的文字、发送按钮与图形验证码元素。
   */
  function inspectNearbyContext(input) {
    let cur = input.parentElement;
    let depth = 0;
    const textSnippets = [];
    const sendButtons = [];
    const captchaMedia = [];

    while (cur && depth < 3) {
      const tag = getTagName(cur);
      if (tag === 'BODY' || tag === 'HTML') break;

      const candidateInputs = collectElementsDeep(cur, isCandidateInput);
      const isDirectParent = depth === 0;
      // 如果已经到达包含多个非同格输入框的表单大容器，停止向更外层扩散按钮/文本上下文
      if (!isDirectParent && candidateInputs.length > 1) {
        break;
      }

      const rawText = getElementText(cur).replace(/\s+/g, ' ').trim();
      if (rawText && rawText.length <= 180 && candidateInputs.length <= 1) {
        textSnippets.push(rawText);
      }

      // 在当前允许的局部容器内查找按钮与验证码图片
      const locals = collectElementsDeep(cur);
      for (let i = 0; i < locals.length; i++) {
        const el = locals[i];
        if (el === input) continue;

        if (isActionableButton(el)) {
          const btnText = (
            getElementText(el) ||
            getAttr(el, 'value') ||
            getAttr(el, 'aria-label') ||
            getAttr(el, 'title')
          )
            .replace(/\s+/g, ' ')
            .trim();
          if (btnText && btnText.length <= 40) {
            sendButtons.push(btnText);
          }
        }

        const elTag = getTagName(el);
        if (elTag === 'IMG' || elTag === 'CANVAS' || elTag === 'SVG') {
          const mediaHint = [
            getAttr(el, 'alt'),
            getAttr(el, 'title'),
            getAttr(el, 'src'),
            getAttr(el, 'id'),
            getAttr(el, 'class'),
            getAttr(el, 'aria-label')
          ]
            .filter(Boolean)
            .join(' ');
          if (mediaHint) {
            captchaMedia.push(mediaHint);
          }
        }
      }

      // 若直接父层已有 2 个输入框（例如 [手机号框][验证码框][按钮] 共用同一行），不再上溯外层
      if (isDirectParent && candidateInputs.length > 1) {
        break;
      }

      cur = cur.parentElement;
      depth++;
    }

    return {
      nearbyText: textSnippets.join(' ').trim().slice(0, 180),
      sendButtons,
      captchaMedia
    };
  }

  /**
   * 提取输入框的结构化元数据。
   */
  function extractInputMetadata(input) {
    const type = String(getAttr(input, 'type') || input.type || 'text')
      .trim()
      .toLowerCase();
    const autocomplete = String(
      getAttr(input, 'autocomplete') || input.autocomplete || ''
    )
      .trim()
      .toLowerCase();
    const name = getAttr(input, 'name').trim();
    const id = getAttr(input, 'id').trim();
    const placeholder = getAttr(input, 'placeholder').trim();
    const ariaLabel = getAttr(input, 'aria-label').trim();
    const title = getAttr(input, 'title').trim();
    const dataTestId = (
      getAttr(input, 'data-testid') ||
      getAttr(input, 'data-test') ||
      getAttr(input, 'data-qa')
    ).trim();
    const className = getAttr(input, 'class').trim();
    const inputMode = String(
      getAttr(input, 'inputmode') || input.inputMode || ''
    )
      .trim()
      .toLowerCase();
    const maxLength = parsePositiveIntAttr(input, 'maxlength');
    const size = parsePositiveIntAttr(input, 'size');
    const pattern = getAttr(input, 'pattern').trim();
    const labelText = collectAssociatedLabelText(input);
    const context = inspectNearbyContext(input);

    const coreText = [
      name,
      id,
      placeholder,
      ariaLabel,
      title,
      dataTestId,
      labelText
    ]
      .filter(Boolean)
      .join(' ');

    return {
      type,
      autocomplete,
      name,
      id,
      placeholder,
      ariaLabel,
      title,
      dataTestId,
      className,
      inputMode,
      maxLength,
      size,
      pattern,
      labelText,
      coreText,
      nearbyText: context.nearbyText,
      sendButtons: context.sendButtons,
      captchaMedia: context.captchaMedia
    };
  }

  function isSingleCharSlot(el) {
    if (!isCandidateInput(el)) return false;
    const maxLen = parsePositiveIntAttr(el, 'maxlength');
    const size = parsePositiveIntAttr(el, 'size');
    return maxLen === 1 || size === 1;
  }

  /**
   * 检测 4~8 格独立分格 OTP 输入框（如 6 个 maxlength="1" 框）。
   */
  function detectSplitOtpGroup(input, meta) {
    if (!isSingleCharSlot(input)) return null;

    let container = input.parentElement;
    let groupInputs = null;

    for (let depth = 0; depth < 2 && container; depth++) {
      const tag = getTagName(container);
      if (tag === 'BODY' || tag === 'HTML') break;

      const allCandidates = collectElementsDeep(container, isCandidateInput);
      const singleSlots = allCandidates.filter(isSingleCharSlot);

      if (
        allCandidates.length >= 4 &&
        allCandidates.length <= 8 &&
        singleSlots.length === allCandidates.length &&
        singleSlots.includes(input)
      ) {
        groupInputs = singleSlots;
        break;
      }
      container = container.parentElement;
    }

    if (!groupInputs) return null;

    // 校验容器及其仅包裹本组格子的外层父文本，防误伤分格支付密码、卡号或日期格
    let contextText = getElementText(container)
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 200);
    const parentWrap = container.parentElement;
    if (
      parentWrap &&
      getTagName(parentWrap) !== 'BODY' &&
      getTagName(parentWrap) !== 'HTML'
    ) {
      const parentInputs = collectElementsDeep(parentWrap, isCandidateInput);
      if (parentInputs.length === groupInputs.length) {
        const parentText = getElementText(parentWrap)
          .replace(/\s+/g, ' ')
          .trim()
          .slice(0, 240);
        if (parentText) contextText = `${contextText} ${parentText}`;
      }
    }

    const combinedCheckText = [
      meta.coreText,
      meta.className,
      contextText
    ]
      .filter(Boolean)
      .join(' ');

    if (
      SPLIT_NEGATIVE_ZH_RE.test(combinedCheckText) ||
      SPLIT_NEGATIVE_EN_RE.test(splitCamelAndTokens(combinedCheckText))
    ) {
      return { blocked: true };
    }

    return {
      blocked: false,
      count: groupInputs.length
    };
  }

  function buildLabelPreview(meta) {
    const raw =
      meta.placeholder ||
      meta.labelText ||
      meta.ariaLabel ||
      meta.name ||
      meta.id ||
      meta.title ||
      '未命名输入框';
    const clean = raw.replace(/\s+/g, ' ').trim();
    return clean.length > 26 ? clean.slice(0, 25) + '…' : clean;
  }

  /**
   * 对单个 <input> 进行综合评估并给出防护决策。
   */
  function analyzeInput(input) {
    const emptyResult = {
      isOtp: false,
      score: 0,
      kind: 'none',
      allowTypeConversion: false,
      reasons: [],
      labelPreview: ''
    };

    if (!isCandidateInput(input)) {
      return emptyResult;
    }

    const meta = extractInputMetadata(input);
    const labelPreview = buildLabelPreview(meta);

    // 1. 绝不豁免的强支付/登录密码词直接熔断拦截
    if (
      hasHardPasswordKeyword(meta.coreText) ||
      hasHardPasswordKeyword(meta.nearbyText)
    ) {
      return { ...emptyResult, labelPreview };
    }

    // 2. 分格 OTP 输入框检测
    const splitInfo = detectSplitOtpGroup(input, meta);
    if (splitInfo) {
      if (splitInfo.blocked) {
        return { ...emptyResult, labelPreview };
      }
      return {
        isOtp: true,
        score: 6,
        kind: 'split_otp',
        allowTypeConversion: true,
        reasons: [`检测到 ${splitInfo.count} 格独立验证码输入框`],
        labelPreview
      };
    }

    // 3. 检查自身核心属性是否直接命中明确 OTP 词或强负向词
    const selfExplicitOtp = hasExplicitOtpKeyword(meta.coreText);
    const classExplicitOtp = hasExplicitOtpKeyword(meta.className);
    const selfNegative = hasNegativeKeyword(meta.coreText);

    // 若自身核心属性命中非 OTP 强负词（密码/手机号/邮箱/用户名/卡号/邀请码等），直接排除
    if (!selfExplicitOtp && selfNegative) {
      return { ...emptyResult, labelPreview };
    }

    // 若本身明显是用于非验证码类型的 autocomplete（如 username/tel/email/cc-*），且无明确 OTP 词则排除
    if (
      !selfExplicitOtp &&
      meta.autocomplete &&
      NEGATIVE_AUTOCOMPLETE_RE.test(meta.autocomplete)
    ) {
      return { ...emptyResult, labelPreview };
    }

    // 若 maxLength >= 11（如 11 位手机号或长密码/文本），且自身属性及 class 均无明确 OTP 词则排除
    if (
      meta.maxLength !== null &&
      meta.maxLength >= 11 &&
      !selfExplicitOtp &&
      !classExplicitOtp
    ) {
      return { ...emptyResult, labelPreview };
    }

    let score = 0;
    let kind = 'none';
    const reasons = [];

    // 4. 正向打分
    if (selfExplicitOtp) {
      score += 6;
      reasons.push('字段属性或标签含明确验证码关键词');
      if (hasCaptchaKeyword(meta.coreText)) {
        kind = 'captcha';
      } else {
        kind = 'sms_or_otp';
      }
    } else if (classExplicitOtp) {
      score += 5;
      reasons.push('元素样式类名含明确验证码关键词');
      kind = hasCaptchaKeyword(meta.className) ? 'captcha' : 'sms_or_otp';
    } else if (
      meta.nearbyText &&
      hasExplicitOtpKeyword(meta.nearbyText) &&
      !hasNegativeKeyword(meta.nearbyText)
    ) {
      score += 5;
      reasons.push('紧邻说明文字含验证码关键词');
      kind = hasCaptchaKeyword(meta.nearbyText) ? 'captcha' : 'sms_or_otp';
    }

    // 邻近发送验证码按钮（+4）
    const matchedBtn = meta.sendButtons.find(
      (btnText) =>
        SEND_CODE_BTN_ZH_RE.test(btnText) ||
        SEND_CODE_BTN_EN_RE.test(splitCamelAndTokens(btnText)) ||
        COUNTDOWN_BTN_RE.test(btnText)
    );
    if (matchedBtn && (meta.maxLength === null || meta.maxLength <= 10)) {
      score += 4;
      reasons.push(`邻近「${matchedBtn}」按钮`);
      if (kind === 'none') kind = 'sms_or_otp';
    }

    // 邻近图形验证码图片/文字（+4）
    const hasCaptchaMedia = meta.captchaMedia.some(
      (hint) => hasExplicitOtpKeyword(hint) || hasCaptchaKeyword(hint)
    );
    const hasCaptchaNearbyText =
      hasCaptchaKeyword(meta.nearbyText) ||
      CAPTCHA_HINT_ZH_RE.test(meta.sendButtons.join(' '));
    if (hasCaptchaMedia || hasCaptchaNearbyText) {
      score += 4;
      reasons.push('邻近图形验证码图像或换一张控件');
      kind = 'captcha';
    }

    // 弱信号：泛词（仅辅助叠加，不单独达标）
    const nameOrIdTokenized = splitCamelAndTokens(
      [meta.name, meta.id, meta.dataTestId].filter(Boolean).join(' ')
    );
    if (
      WEAK_GENERIC_CODE_EXACT_RE.test(meta.name) ||
      WEAK_GENERIC_CODE_EXACT_RE.test(meta.id) ||
      WEAK_GENERIC_CODE_TOKEN_RE.test(nameOrIdTokenized)
    ) {
      score += 2;
      reasons.push('字段标识包含 code/verify 特征');
    }

    // 弱信号：长度 4~8 位
    if (meta.maxLength !== null && meta.maxLength >= 4 && meta.maxLength <= 8) {
      score += 1;
      reasons.push(`限制长度 ${meta.maxLength} 位`);
    }

    // 弱信号：数字键盘或 4~8 位数字 pattern
    if (
      meta.inputMode === 'numeric' ||
      (meta.pattern && NUMERIC_OTP_PATTERN_RE.test(meta.pattern))
    ) {
      score += 1;
      reasons.push('数字输入模式或 4~8 位数字校验');
    }

    const isOtp = score >= 4;
    if (!isOtp) {
      return { ...emptyResult, score, labelPreview };
    }

    if (kind === 'none') {
      kind = 'sms_or_otp';
    }

    // 若整个相关上下文存在非明确 OTP 复合词的“密码”字样，不允许将 type="password" 转为明文
    const combinedAllText = [
      meta.coreText,
      meta.className,
      meta.nearbyText
    ].join(' ');
    const strippedCombined = combinedAllText.replace(
      OTP_COMPOUND_PASSWORD_ZH_RE,
      ' '
    );
    const strippedTokenized = splitCamelAndTokens(strippedCombined).replace(
      OTP_COMPOUND_PASSWORD_EN_RE,
      ' '
    );
    const hasUnqualifiedPasswordRisk =
      !selfExplicitOtp &&
      (hasNegativeKeyword(combinedAllText) ||
        /密码/.test(strippedCombined) ||
        /\bpass(?:word|wd)?\b/i.test(strippedTokenized));

    const allowTypeConversion =
      !hasUnqualifiedPasswordRisk &&
      (score >= 5 || selfExplicitOtp || classExplicitOtp);

    return {
      isOtp: true,
      score,
      kind,
      allowTypeConversion,
      reasons,
      labelPreview
    };
  }

  return {
    splitCamelAndTokens,
    extractInputMetadata,
    detectSplitOtpGroup,
    analyzeInput,
    collectInputsDeep,
    collectElementsDeep,
    isCandidateInput
  };
});
