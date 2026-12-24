import type { ApiWork } from './api.js';

/** 发现页里单独组成的一排：用站内搜索，或读站点的某个频道。结果再按标题筛一次。与 iOS 的 DiscoverTopic 保持一致。 */
export interface DiscoverTopic {
  id: string;
  label: string;
  /** 作品所属的分类，跟着“媒体类型”显示或隐藏。 */
  category: string;
  /** 用户没有选这个分类时，这一排是不是也不显示。 */
  followsInterests: boolean;
  /** 按搜索结果的准确程度排列。 */
  sites: readonly string[];
  read: { keyword: string } | { feed: string; filters: Record<string, string> };
  accepts: (title: string) => boolean;
}

const refusedAlways =
  'deep[ _-]*fake|face[ _-]*swap|换脸|換臉|celeb|nudify|undress|名人|明星' +
  '|loli|shota|萝莉|蘿莉|ロリ|로리|正太|ショタ|쇼타|未成年|미성년|幼女|幼童|儿童|兒童|女子高生|女子中学生|小学生|小學生' +
  '|under[ _-]*age|pre[ _-]*teen|jail[ _-]*bait|school[ _-]*(?:girl|boy)' +
  '|(?<![a-z])(?:child|children|kids?|minors?|teens?|teenagers?)(?![a-z])';
const refusedComics =
  refusedAlways +
  '|少女|女高|(?<!最)高中|高校|(?<![韩韓中美])[国國]中(?![文字])|初中|中学|中學|小学|小學|校服|制服|女学生|女學生|学生妹|學生妹' +
  '|女童|男童|(?<![a-z])jk(?![a-z])|여고|고딩|중딩|소녀|여학생';
const refusedInVideos = new RegExp(refusedAlways, 'i');
const refusedInComics = new RegExp(refusedComics, 'i');
/** 大写的 AI、A.I.，或任意大小写的 ai generated、ai porn。 */
const namesAi = /(?<![A-Za-z])(?:AI|A\.I\.|[Aa][Ii][ _-]?(?:[Gg][Ee][Nn][Ee][Rr][Aa][Tt][Ee][Dd]|[Pp][Oo][Rr][Nn][Oo]?))(?![A-Za-z])/;

/** 只收标题写明是 AI 的作品；标题含有换脸、名人或未成年字样的不收。只看标题，不能保证挡下所有这类作品。 */
export const aiVideo: DiscoverTopic = {
  id: 'aiVideo',
  label: 'AI成人视频',
  category: 'adult',
  followsInterests: true,
  sites: ['xvideos', 'xhamster', 'pornhub', 'eporner'],
  read: { keyword: 'ai generated' },
  accepts: (title) => namesAi.test(title) && !refusedInVideos.test(title),
};

/** 韩国彩色条漫的中文版。漫画不在默认分类里，这一排不跟着分类选择隐藏。 */
export const colorComics: DiscoverTopic = {
  id: 'colorComics',
  label: '中文彩漫',
  category: 'doujin',
  followsInterests: false,
  sites: ['jm'],
  read: { feed: 'category', filters: { category: 'hanman', sort: 'mr' } },
  accepts: (title) => !refusedInComics.test(title),
};

export const discoverTopics: readonly DiscoverTopic[] = [aiVideo, colorComics];

/** 初次设定时预选的分类，与 iOS 一样只放影片。 */
export const videoCategories: readonly string[] = ['jav', 'adult', 'shortvideo', 'aiDrama', 'live'];

/** 单独占一排的站点。 */
export const pinnedSite = 'porn91';

export function acceptedWorks(topic: DiscoverTopic | undefined, works: ApiWork[]) {
  return topic ? works.filter((work) => topic.accepts(work.title)) : works;
}
