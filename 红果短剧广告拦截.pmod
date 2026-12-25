// @pipe-pmod 1 module
// 红果短剧广告拦截的 Pipe 移植版，原为 Loon 插件 hgdj.lpx。
// 原作 Tartarus2014：https://github.com/Tartarus2014/Loon-Script
// 规则原文嵌入；上游更新由 Muse 自动重新转换并上传到 H-kl/pipe。
/** @satisfies {PmodSubModule} */
export default {
  meta: {
    name: "红果短剧广告拦截",
    desc: "拦截红果短剧及字节系相关广告请求，同时直连内容服务器避免加载异常。",
    author: "Tartarus2014",
    category: "去广告",
    homepage: "https://github.com/Tartarus2014/Loon-Script",
    icon: "https://raw.githubusercontent.com/Tartarus2014/For-own-use/refs/heads/master/Color/HongGuoDuanJu.png",
    version: "1.0.0",
  },
  configure(ctx) {
    ctx.rules([
      // 红果核心广告拦截（必加）
      "DOMAIN-SUFFIX,hongguoapp.com,REJECT",
      "DOMAIN-SUFFIX,hongguosdk.com,REJECT",
      "DOMAIN-SUFFIX,pangolin-sdk-toutiao.com,REJECT",
      "DOMAIN-SUFFIX,pglstatp-toutiao.com,REJECT",
      "DOMAIN-KEYWORD,ad-union-sdk,REJECT",
      "DOMAIN-KEYWORD,be-pack,REJECT",
      "DOMAIN-KEYWORD,hongguo.ad,REJECT",
      // 字节系广告兜底（红果隶属字节）
      "DOMAIN-SUFFIX,ad.pangle.cn,REJECT",
      "DOMAIN-SUFFIX,ad.pangolin.cn,REJECT",
      "DOMAIN-SUFFIX,zijieapi.com,REJECT",
      "DOMAIN-KEYWORD,tnc.snssdk,REJECT",
      // 红果内容直连（避免加载异常）
      "DOMAIN-SUFFIX,hongguo.com,DIRECT",
      "DOMAIN-SUFFIX,hongguo.douyin.com,DIRECT",
      "DOMAIN-SUFFIX,byteimg.com,DIRECT",
      "DOMAIN-SUFFIX,pstatp.com,DIRECT",
    ]);
  },
};
