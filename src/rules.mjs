import { createHash } from 'node:crypto';
import { closeSync, openSync, readdirSync, readFileSync, readSync, realpathSync, statSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { gunzipSync, inflateSync } from 'node:zlib';
import {
  DEFAULT_CONFIG,
  MANIFEST_FILENAME,
  findLatestIndexEntryForManifest,
  findLatestManifestForSource,
  findManifestForTile,
  inspectPathNetworkSafety,
  isInScope,
  isNetworkUncPath,
  isUnsafeNetworkPath,
  loadManifestIndex,
  matchGlob,
  normPath,
  pathKey,
  readManifestIfPresent,
  safeExistsSync,
  scopedMemo,
  withPathSafetyCache,
} from './config.mjs';
import {
  IMAGE_EXT_RE,
  MEDIA_EXT_RE,
  PDF_EXT_RE,
  VIDEO_EXT_RE,
  probeImage,
  probeMedia,
  parseImageBuffer,
  describePdfScanTruncation,
  probePdfImageWrapper,
  sha256File,
} from './image-probe.mjs';
import { planTiles } from './slicer.mjs';

// Filename-only (basename) detector for downscaled/contact-sheet files so directory names like
// `data-grid/`, `montage/`, or `sheet1/` and UI assets like `css-grid.png` / `sprite_grid.png` never false-positive.
export const CONTACT_SHEET_FILENAME_RE =
  /(?:^|[_.-])(?:360p|480p|540p|contact[_-]?sheet|(?:contact|qc|thumb|thumbs|thumbnail|frame|frames|preview)[_-]?sheet|sheet_?\d+|montage|(?:thumb|thumbs|thumbnail|frame|frames|contact|qc|preview|video)[_-]?grid|grid[_-]?(?:sheet|qc|preview|thumb|thumbs|frames|\d+x\d+)|qc[_-]?small|lowres|downscale)(?:$|[._-])/i;

export function isContactSheetFilename(nameOrPath) {
  if (typeof nameOrPath !== 'string' || !nameOrPath.trim()) return false;
  return CONTACT_SHEET_FILENAME_RE.test(basename(nameOrPath));
}

export function buildTileSizeFlags(config) {
  if (!config) return '';
  if (
    config.tileMaxSide !== DEFAULT_CONFIG.tileMaxSide ||
    config.maxSide !== DEFAULT_CONFIG.maxSide ||
    config.tileOverlap !== DEFAULT_CONFIG.tileOverlap
  ) {
    return ` --max-side ${config.tileMaxSide} --overlap ${config.tileOverlap}`;
  }
  return '';
}

const QC_CONTEXT_RE =
  /(?:^|[\\/_.\s-])(?:qc|audit|check|verify|inspect|review|preview|watch|sheet|grid|montage|contact|small|proxy|thumb|thumbnail|360p|480p|540p|lowres|downscale|tile)(?:$|[\\/_.\s-])/i;

// Non-visual software/infra/ML technical phrases masked before visual-claim matching so ordinary
// engineering updates ("mobile build passed", "header parsing tests", "buffer overflow fix",
// "grid search completed", "design doc updated", "Docker image is fine", "layout engine refactor",
// "image upload endpoint", "SSR page on the server") NEVER false-positive.
const NON_VISUAL_TECH_PHRASE_RE =
  /(?:\b(?:screenshot|snapshot|image|e2e|ui)\s+(?:regression\s+|diff\s+)?(?:tests?|test\s+jobs?|test\s+suites?|jobs?|suites?|pipelines?|workflows?|baselines?)\b|\b(?:docker|container|base|iso|vm|disk|boot|kernel|firmware|os|oci|registry|alpine|ubuntu|debian|centos|podman|node|python|golang|rust|nginx|redis|postgres|mysql|mongo)\s+images?\b|\bimages?\s+tags?\b|\b(?:mobile|desktop|tablet|android|ios|macos|windows|linux|web|client|app|electron|tauri|native|frontend|backend)\s+(?:app\s+)?(?:builds?|installers?|bundles?|packages?|binaries|binary|releases?|pipelines?|ci|sdks?|tests?|clients?)\b|\b(?:http|https|tcp|ip|udp|packet|request|response|jwt|auth|csv|tsv|file|binary|elf|pe|png|jpeg|jpg|bmp|webp|protocol|mime|email|host|cache|cors|csp|grpc|tls|ssl)\s+headers?\b|\bheaders?\s+(?:parsing|parser|parsers|validation|validator|fields?|values?|checks?|tests?|handling|serialization|deserialization)\b|\b(?:button|card|modal|dialog|navbar|nav|sidebar|footer|form|menu|table|layout|page|homepage|view|ui|ux|component)\s+(?:component\s+)?(?:unit\s+|integration\s+|e2e\s+|snapshot\s+)?(?:tests?|test\s+suites?|specs?|builds?|linters?|typechecks?)\b|\b(?:layout|image|screenshot|video|page|screen|ui|ux|header|footer|button|card|modal|sidebar|nav|menu|icon|chart|font|text|render(?:ing)?)\s+(?:(?:title|upload|transcoding|transition|routing|utility|engine|state|data|api|cache|auth|seo)\s+){0,2}(?:engine|endpoint|endpoints|upload|utility|utilities|function|functions|method|methods|class|classes|module|modules|helper|helpers|handler|handlers|service|services|controller|controllers|worker|workers|queue|queues|pipeline|pipelines|config|configs|metadata|schema|logic|refactor(?:ing|ed)?|loader|loaders|parser|parsers|store|hook|hooks)\b|\bssr\s+(?:pages?|rendering|renders?)\b|\b(?:buffer|stack|heap|integer|int|uint|arithmetic|memory|queue|ring\s+buffer|counter|array|index|numeric)\s+overflows?\b|\bgrid\s+search(?:es|ing)?\b|\bdesign\s+(?:doc|docs|document|documents|spec|specs|specification|rfc|proposal|pattern|patterns|architecture)\b|(?:화면|스크린샷|이미지|영상|레이아웃|페이지|버튼|헤더|푸터|메뉴|카드|모달|렌더링|텍스트)\s*(?:전환|업로드|생성|처리|파싱|인코딩|트랜스코딩|유틸|관리|상태)?\s*(?:로직|함수|모듈|클래스|컴포넌트|엔드포인트|API|파이프라인|큐|설정|메타데이터|리팩터링|테스트|빌드)|\b(?:retry|retries|polling|poll|backoff|back-off|heartbeat|cron|timer|batch|sync|flush|refresh|keep-?alive|ping|health[- ]?check|scrape|sampling|reconnect|webhook|job|queue|scheduler|rate[- ]?limit)\s+(?:intervals?|spacing|gaps?|delays?|periods?|cadence|windows?)\b|(?:웹훅|재시도|폴링|타이머|배치|크론|하트비트|백오프|동기화|스케줄러?|요청|전송|헬스\s*체크|재연결|큐|작업|잡|로그|캐시)\s*(?:의\s*)?(?:재시도\s*|요청\s*|전송\s*|실행\s*)?(?:간격|주기|딜레이)|\bfeature\s+(?:toggles?|flags?|switch(?:es)?|gates?)\b|\b(?:corner|edge)\s+cases?\b|\b(?:vanishing|exploding|clipped|clipping|clip|accumulated|accumulating)\s+(?:the\s+)?gradients?\b|\bgradients?\s+(?:descent|clipping|norms?|accumulation|checkpointing|updates?|flow)\b|\b(?:background|bg)\s+(?:jobs?|workers?|tasks?|threads?|process(?:es)?|sync|queues?|services?|fetch(?:es)?|refresh(?:es)?|mode|processing)\b|\bin\s+the\s+background\b|(?:배경|백그라운드)\s*(?:작업|잡|프로세스|스레드|동기화|실행|처리)|\bwrap(?:s|ped|ping)?\s+(?:the|a|an|it|this|that|these|those|them|each|every|all|our|its|their|my)\s+(?:[\w.'-]+\s+){0,3}?(?:in|with|around|into)\s+(?:a\s+|an\s+|the\s+|its\s+own\s+|our\s+|their\s+|one\s+)?[\w-]+)/gi;

// Explicit non-visual code/infra/backend/data subjects used to prevent false positives on non-visual replies
const NON_VISUAL_SUBJECT_RE =
  /(?:\b(?:diff|code|patch|pr|pull\s+request|commit|branch|build|ci|pipeline|unit\s+tests?|tests?|test\s+suite|api|endpoint|endpoints|server|hydration|ssr|query|queries|sql|schema|migration|migrations|buffer|allocator|parser|compiler|linter|lint|typecheck|types?\s+check|installer|package|bundle|container|docker|lockfile|dependency|dependencies|cron|cron\s+job|cron\s+windows?|time\s+ranges?|date\s+ranges?|payload|payloads|bytes?|kb|mb|gb|limits?|quotas?|logs?|log\s+lines?|stack\s*trace|network\s+tab|requests?|responses?|json\s+output|xml\s+output|stdout|stderr|latency|p95|p99|profiled?|null\s+check|readme|seo|metadata|refactor(?:ed|ing)?|upload|transcoding|utility\s+function)\b|로그|쿼리|범위|마이그레이션|리팩터링|로직|빌드|테스트|엔드포인트|서버|응답|도커|의존성|락파일|파서|메타데이터|지연)/i;

// Zero-failure / no-defect phrases stripped before checking inspection-failure negations so
// "Visual QC passed, 0 failed.", "none failed", "no failing tiles", "nothing incomplete",
// "실패 0건", "실패한 곳 없어요" are NEVER mistakenly discarded as failed/incomplete inspections!
const ZERO_FAILURE_PHRASE_RE =
  /(?:\b(?:0|zero|no|none|nothing|without\s+(?:any\s+)?)\s+(?:(?:tests?|tiles?|checks?|items?|frames?|screens?|pages?|issues?|errors?|cases?)\s+)?(?:failed|failing|failures?|incomplete|unverified|unchecked|broken|missing)\b|\b(?:failed|failing|failures?|incomplete)\s*[:=-]?\s*0\b|(?:실패|누락|오류|미완료|미검수|결함)(?:한\s*(?:곳|것|타일|항목|부분|케이스)?|된\s*(?:곳|것|타일|항목|부분|케이스)?)?\s*(?:[:=-]?\s*0\s*건?|하나도\s*없|전혀\s*없|없(?:음|어|습|다|고|이|는)))/gi;

const VISUAL_NOUN_RE =
  /(?:\b(?:visual|visually|qc|screenshots?|screens?|layouts?|ui|ux|renders?|rendering|frames?|tiles?|pixels?|pixel[- ]?perfect|pixel[- ]?aligned|clips?|videos?|captures?|overlays?|badges?|banners?|thumbnails?|viewports?|canvases?|dialogs?|modals?|tooltips?|images?|spacing|alignment|margins?|padding|typography|contrast|colors?|colours?|dark\s*mode|light\s*mode|themes?|shadows?|borders?|proportions?|headers?|footers?|sidebars?|navbars?|navs?|navigation|menus?|logos?|icons?|titles?|headings?|labels?|texts?|fonts?|elements?|widgets?|panels?|hero(?:\s+section)?|cta|buttons?|cards?|dashboards?|homepages?|webpages?|pages?|views?|forms?|breakpoints?|responsive|figma|mockups?|mocks?|design|grid|desktop|mobile|tablet|charts?|graphs?|plots?|subtitles?|captions?|lower\s+thirds?|safe\s+area|truncation|clipping|misalignment|avatars?|circles?|chips?|pills?|toggles?|checkbox(?:es)?|checkmarks?|ticks|sliders?|steppers?|accordions?|dropdowns?|popovers?|popups?|drawers?|toasts?|snackbars?|carousels?|galler(?:y|ies)|lightbox(?:es)?|dividers?|underlines?|breadcrumbs?|scrollbars?|ellips[ie]s|gradients?|corners?|radius|radii|outlines?|glyphs?|illustrations?|backdrops?|spinners?|progress\s+bars?|focus\s+rings?|hover\s+states?|swatch(?:es)?|palettes?|favicons?|emojis?|wordmarks?|arrows?|stars|dots|backgrounds?|foregrounds?|headlines?)\b|화면|스크린샷|이미지|영상|레이아웃|타일|픽셀|검수|디자인|시안|버튼|위치|정렬|여백|간격|헤더|푸터|카드|글자|글씨|텍스트|대시보드|모바일|데스크톱|틀어짐|페이지|메뉴|로고|요소|모달|팝업|폼|네비|내비|제목|아이콘|배너|사이드바|다크\s*모드|라이트\s*모드|색상|색깔|대비|그림자|차트|라벨|자막|렌더링|반응형|크기|본문|패딩|마진|아바타|배지|뱃지|툴팁|토스트|드롭다운|체크박스|밑줄|모서리|테두리|그라데이션|썸네일|갤러리|캐러셀|슬라이더|토글|말줄임|스크롤바|오버레이|일러스트|탭|프로필\s*사진|정사각형|원형|테마|배경|폰트|글꼴|(?<![가-힣])색(?=[은는이가을를도만의]|\s|$)|(?<![가-힣])(?:너비|높이|폭)(?=[은는이가을를도만의]|\s|$))/i;

// Unambiguous "did not see / could not find any defects" OR visual-only defect-resolved declarations
const NO_DEFECT_CLAIM_RE =
  /(?:\b(?:didn't|did\s+not|couldn't|could\s+not|can't|cannot|don't|do\s+not|haven't|hasn't)\s+(?:see|find|found|spot|notice|detect|observe)\s+(?:any\s+)?(?:visual\s+|ui\s+|layout\s+|text\s+|rendering\s+|pixel\s+)?(?:clipping|overflows?|overlaps?|misalignments?|defects?|issues?|problems?|regressions?|truncation|glitches|artifacts|bugs?|cut[- ]?offs?)\b|(?:잘린|깨진|겹친|틀어진|어긋난|잘림|깨짐|겹침|틀어짐|이상|문제|결함|오류).{0,18}(?:못\s*찾|안\s*보|보이지\s*않|발견되지\s*않|하나도\s*없|전혀\s*없|없))/i;

// Unambiguously visual defect-resolved phrasing (cannot describe backend cron windows / log lines / byte limits)
const STRICT_VISUAL_DEFECT_RESOLVED_RE =
  /(?:\b(?:no\s+longer|doesn't|does\s+not|don't|do\s+not|isn't|is\s+not|aren't|are\s+not|never|stopped)\s+(?:clip(?:s|ped|ping)?|overflow(?:s|ed|ing)?|truncat(?:e|es|ed|ing)|cut\s*off|misalign(?:s|ed|ing)?|bleed(?:s|ing)?|glitch(?:es|ing)?|distort(?:s|ed|ing)?|blur(?:s|red|ring)?|cover(?:s|ed|ing)?|obscur(?:e|es|ed|ing))\b|\bnothing\s+(?:is\s+|looks?\s+|gets?\s+)?(?:clipped|overlapping|overlapped|overflowing|cut\s*off|truncated|misaligned|wrapped|cropped|covered|obscured)\b|(?:안\s*(?:잘리|잘려|잘렸|잘림|넘치|넘쳐|넘쳤|넘침|깨지|깨져|깨졌|깨짐|틀어지|틀어져|틀어졌|틀어짐|어긋나|어긋났|어긋남|밀리|밀려|밀렸|찌그러지|찌그러져|뭉개지|뭉개져|가리|가려|가렸|나가|나갔)|(?:잘리|넘치|깨지|틀어지|어긋나|가리|나가)지\s*않))/i;

// Domain-dependent defect-resolved phrasing (`overlap`, `wrap`, `fits inside`, `안 겹쳐`) — requires visual noun & no non-visual subject!
const CONTEXTUAL_DEFECT_RESOLVED_RE =
  /(?:\b(?:no\s+longer|doesn't|does\s+not|don't|do\s+not|isn't|is\s+not|aren't|are\s+not|never|stopped)\s+(?:overlap(?:s|ped|ping)?|wrap(?:s|ped|ping)?|collide|colliding)\b|\b(?:text|labels?|titles?|headings?|buttons?|content|copy|items?|elements?|cards?|logos?|icons?|navs?|menus?|modals?|dialogs?|forms?|subtitles?|captions?)\s+(?:now\s+)?(?:fits?|stays?)\s+(?:inside|within|in|cleanly|properly|nicely|fine)\b|(?:안\s*(?:겹치|겹쳐|겹쳤|겹침)|겹치지\s*않))/i;

// Unambiguous visual QC completion claims (every short English keyword is word-boundary anchored so `build` never hits `ui`)
const EXPLICIT_CLAIM_DONE_RE =
  /(?:\bvisual\s*qc\s*(?:passed|pass|complete|completed|done|ok|okay|clean|green)\b|\bqc\s*[:=-]?\s*(?:passed|pass|complete|completed|done|ok|okay|clean|green)\b|\bvisually\s+(?:verified|checked|inspected|reviewed|audited|confirmed|approved|clean|fine|good|ok|okay|solid|intact|aligned|correct)\b|\b1:1\s*(?:native|pixel)?\s*(?:qc|inspection|check|verification|review)\s*(?:passed|pass|complete|completed|done|ok)\b|\bverified\s+at\s+(?:1:1|native)\b|\b(?:is|are|looks?)\s+pixel[- ]?perfect\b|\bpixel[- ]?aligned\b|\bmatch(?:es)?\s+(?:the\s+)?(?:figma|mockup|mock|design|spec)\b|\bno\s+(?:visual|ui|layout|rendering|display|text|pixel)\s+(?:defects?|overflows?|clipping|overlaps?|issues?|problems?|regressions?|truncation|misalignments?)\b|\b0\s+(?:visual\s+)?(?:defects?|clipping|regressions?)\b|\bnothing\s+(?:is\s+)?(?:clipped|overlapping|cut\s*off|truncated|misaligned)\b|\bLGTM\b.{0,50}\b(?:screens?|screenshots?|ui|layouts?|images?|shots?|frames?|renders?|clips?|tiles?|visual|pages?)\b|검수\s*(?:완료|끝|통과|이상\s*없|오케이|ok)|스크린샷\s*(?:확인|검수)\s*(?:완료|끝|통과|이상\s*없|문제\s*없)|(?:화면|스크린샷|이미지|영상|레이아웃|디자인|시안|버튼|정렬|페이지|텍스트|글씨|로고|메뉴|사이드바|푸터|헤더|아이콘|차트|라벨|자막|다크\s*모드|색상|렌더링|\bUI\b).{0,28}(?:이상\s*없|문제\s*없|잘림\s*없|겹침\s*없|틀어짐\s*없|틀어진\s*데\s*(?:하나도\s*)?없|깨진\s*(?:곳|부분|텍스트|글자)?\s*없|깔끔|(?<!비)정상|똑같|딱\s*맞|잘\s*맞|맞고|맞아요|맞습니다|잘\s*나와|잘\s*나옵|잘\s*나옴|제대로\s*나와|제대로\s*나옵|잘\s*보여|잘\s*보입|잘\s*보임|다\s*보여|다\s*보입|잘\s*읽혀|잘\s*읽힙|잘\s*붙어|해결됐|해결됨|확인(?:했|함|됨|완료)|검수(?:했|함|됨|완료|통과))|(?:텍스트|글자|글씨|문자)\s*(?:잘림|깨짐|겹침|넘침)\s*없|깨진\s*(?:곳|부분)\s*없|1:1\s*(?:원본\s*)?검수|이상\s*0건|전\s*타일\s*(?:검수|확인)|전\s*구간\s*(?:시청|검수|확인))/i;

// Compositional positive/resolved predicates paired with VISUAL_NOUN_RE in the same non-negated sub-clause
const CONTEXTUAL_CLAIM_DONE_RE =
  /(?:\b(?:looks?|appears?)\s+(?:clean|good|great|fine|correct|right|perfect|pixel[- ]?perfect|ok|okay|solid|intact|aligned|consistent|balanced|crisp|sharp)\b|\b(?:renders?|displays?|shows?\s+up|behaves?)\s+(?:cleanly|correctly|properly|fine|well|as\s+expected|on\s+(?:mobile|desktop|tablet|all))\b|\b(?:is|are)\s+(?:fine|good|great|ok|okay|correct|right|centered|aligned|pixel[- ]?aligned|pixel[- ]?perfect|consistent|balanced|crisp|sharp|clean|intact|visible|legible|readable|on\s+point|a\s+match|identical|gone|fixed|resolved|solved|where\s+it\s+should\s+be|(?:properly|correctly|cleanly|nicely|fully)\s+(?:positioned|aligned|placed|centered|sized|spaced|laid\s+out|rendered|cropped|readable|visible|legible)|(?:positioned|aligned|placed|centered|sized|spaced|laid\s+out|rendered|cropped)\s+(?:properly|correctly|cleanly|nicely))\b|\b(?:stays?|sits?|fits?)\s+(?:inside|within|in|pinned|cleanly|properly|nicely|fine)\b|\blines?\s+up\b|\bmatch(?:es)?\s+(?:the\s+)?(?:figma|mockup|mock|design|spec)\b|\b(?:it'?s|is)\s+a\s+match\b|\b(?:issue|bug|problem|defect|glitch|regression)\s+(?:is\s+)?(?:fixed|gone|resolved|solved|cleared)\b|\bno\s+(?:defects?|overflows?|clipping|overlaps?|regressions?|truncation|misalignments?)\b|\b0\s+(?:overflows?|overlaps?|defects?|regressions?)\b|\bnothing\s+(?:is\s+)?(?:broken|clipped|truncated|to\s+fix)\b|\ball\s+good\b|깨진\s*(?:곳|부분|텍스트|글자)?\s*없|(?:잘림|겹침|틀어짐|넘침)\s*없|틀어진\s*데\s*(?:하나도\s*)?없|똑같|일치|딱\s*맞|잘\s*맞|맞고|잘\s*나와|잘\s*나옵|잘\s*나옴|제대로\s*나와|제대로\s*나옵|잘\s*보여|잘\s*보입|잘\s*보임|다\s*보여|다\s*보입|잘\s*읽혀|잘\s*읽힙|잘\s*붙어|해결됐|해결됨|괜찮(?:아|습|네|음|다)|맞아요|맞습니다|맞네요)/i;

// Compositional visual sign-off predicates when paired with VISUAL_NOUN_RE in the same non-negated sub-clause
const VISUAL_SIGN_OFF_PREDICATE_RE =
  /(?:\b(?:verified|passed|complete|completed|done|checked|inspected|reviewed|audited|approved|confirmed|re-?checked|double-?checked|signed\s+off|ready\s+to\s+ship|intact|lgtm|visible|legible|readable)\b|\bqc\s*[:=-]?\s*pass\b|\bpass(?:ed)?\b|확인(?:했|함|됨|되었|돼|완료|끝)|검수(?:했|함|됨|되었|돼|완료|끝|통과)|점검(?:했|함|됨|완료)|통과(?:했|함|됨)|훑어봤|다시\s*봤|봤는데|비교해\s*봤|이상\s*없|문제\s*없|잘림\s*없|겹침\s*없|깨짐\s*없|틀어짐\s*없|넘침\s*없|깔끔|(?<!비)정상|양호)/i;

// Generic unqualified approval/completion replies when an unresolved blockedMedia read exists and no non-visual engineering subject is present
const GENERIC_BLOCKED_SIGN_OFF_RE =
  /^(?:\s*(?:looks?\s+(?:good|great|fine|clean|right|ok|okay|perfect)|lgtm|all\s+(?:set|good)(?:\s*,\s*looks?\s+(?:good|great|fine|clean))?|perfect(?:\s*,\s*(?:that'?s|it'?s)\s+fixed)?|that'?s\s+fixed|everything\s+(?:looks?|is)\s+(?:good|great|fine|clean|fixed|ok|okay)|좋아\s*보여요?|괜찮아\s*보여요?|다\s*됐습니다|다\s*됐어요|완료됐습니다|완료했어요)\s*[.!?]*\s*)+$/i;

// Only match negations of the INSPECTION/COMPLETION action itself (run AFTER stripping ZERO_FAILURE_PHRASE_RE!)
const VISUAL_NOT_DONE_NEGATION_RE =
  /(?:\b(?:not\s+(?:yet\s+)?(?:been\s+)?(?:yet\s+)?(?:verified|checked|inspected|reviewed|complete|completed|done|passed|ready|approved|confirmed)|(?:don't|do\s+not|never|shouldn't|should\s+not|can't|cannot|won't|will\s+not)\s+(?:yet\s+)?(?:treat|consider|count|mark|call|regard|take|report|assume|record)|(?:won't|will\s+not|can't|cannot|couldn't|could\s+not|didn't|did\s+not|haven't|have\s+not|don't|do\s+not)\s+(?:yet\s+)?(?:sign\s+off|approve|green-?light|vouch|say|comment|speak|conclude|judge|claim)|(?:remains?|remaining|still|yet|needs?|has|have)\s+to\s+be\s+(?:done|verified|checked|inspected|reviewed|completed|finished|confirmed|sliced|tiled)|(?:haven't|hasn't|didn't|did\s+not|couldn't|could\s+not|unable\s+to|cannot|can't)\s+(?:yet\s+)?(?:been\s+)?(?:verify|verified|check|checked|inspect|inspected|review|reviewed|complete|completed|finish|finished|pass|passed|read|open|view|slice|run|confirm|confirmed)|failed|failing|incomplete|unverified|unchecked|please\s+(?:review|confirm|check|verify)|(?:nothing|none)\s+(?:\w+\s+){0,3}?(?:has|have|was|were|is|are)\s+(?:been\s+)?(?:verified|checked|inspected|reviewed|confirmed|looked\s+at|viewed|opened|approved)|(?:verified|checked|inspected|reviewed|confirmed|viewed|opened)\s+yet)\b|아직|미완료|미검수|확인(?:하|해\s*보)?지\s*않|검수(?:하|해\s*보)?지\s*않|확인\s*부탁|검수\s*부탁|안\s*봤|못\s*봤|실패)/i;

const UPPER_PASS_RE = /\bPASS\b/;

// English & Korean negation helpers (strip benign "no problem" / "문제 없이" idioms so they never negate downscale admissions)
const BENIGN_NO_IDIOM_RE = /\b(?:no\s+(?:problems?|issues?|errors?|defects?|bugs?|trouble|worries)|without\s+(?:any\s+)?(?:problems?|issues?|errors?|trouble))\b/gi;
const KO_BENIGN_NO_IDIOM_RE = /(?:문제|이상|오류|결함|에러|차질|지장)\s*없이/g;
const EN_NEGATION_BEFORE_RE =
  /(?:\b(?:did\s+not|didn't|do\s+not|don't|never|avoid(?:ed|ing)?|skip(?:ped|ping)?|ignor(?:ed|ing)|reject(?:ed|ing)|discard(?:ed|ing)?)\s+(?:(?:use|using|watch|watching|check|checking|inspect|inspecting|view|viewing|review|reviewing|rely\s+on|relying\s+on|look\s+at|looking\s+at|shrink|shrinking|downsize|downsizing|downscale|downscaling|reduce|reducing|a|an|the|any)\s+)*$|\b(?:without|instead\s+of|rather\s+than|not\s+(?:using|via|with|from|on|based\s+on|shrinking|downsizing|downscaling|reducing)|no(?:\s+longer\s+using|\s+use\s+of)?)\s+(?:(?:using|watching|checking|inspecting|viewing|reviewing|relying\s+on|looking\s+at|shrinking|downsizing|downscaling|reducing|a|an|the|any)\s+)*$)/i;
const EN_NEGATION_AFTER_RE =
  /^\s*(?:(?:preview|video|image|proxy|sheet|grid|render|frame|copy|version|file|screenshot|thumbnail|thumbnails|montage|capture)\s*){0,2}(?:(?:was|were|is|are)\s+(?:not\s+|never\s+)?(?:skipped|ignored|discarded|avoided|rejected|unused)|(?:wasn't|weren't|isn't|aren't|was\s+not|were\s+not|is\s+not|are\s+not)\s+(?:used|checked|inspected|viewed|reviewed|watched|relied\s+on))\b/i;
const KO_NEGATION_BEFORE_RE = /(?:안\s*쓰고|안\s*보고|안\s*줄이고|쓰지\s*않고|사용하지\s*않고|보지\s*않고|줄이지\s*않고|축소하지\s*않고|리사이즈하지\s*않고|무시하고|건너뛰고|대신)\s*$/;
// Direct post-noun Korean negation (excludes exception particles like `말고`/`외에`/`밖에`/`빼고` which invert meaning when followed by a negative verb!)
const KO_NEGATION_AFTER_RE =
  /^\s*(?:(?:프리뷰|영상|비디오|이미지|사진|화면|스크린샷|캡처|시트|그리드|썸네일|프록시|몽타주|파일|본|버전|결과물|렌더(?:링)?|preview|video|image|proxy|sheet|grid|file)\s*){0,2}(?:을|를|은|는|이|가|으로|로|에|에서|만)?\s*(?:쓰지\s*않|사용하지\s*않|보지\s*않|줄이지\s*않|축소하지\s*않|리사이즈하지\s*않|확인(?:하|해\s*보)?지\s*않|검수(?:하|해\s*보)?지\s*않|참고하지\s*않|의존하지\s*않|사용\s*안|참고\s*안|확인\s*안|검수\s*안|안\s*쓰|안\s*보|안\s*줄|무시하|무시해|건너뛰|건너뛴|버리|버렸|않고|없이|대신|아니라|아닌)/i;
const KO_EXCEPTION_PARTICLE_RE =
  /^\s*(?:(?:프리뷰|영상|비디오|이미지|사진|화면|스크린샷|캡처|시트|그리드|썸네일|프록시|몽타주|파일|본|버전|결과물|렌더(?:링)?|preview|video|image|proxy|sheet|grid|file)\s*){0,2}(?:을|를|은|는|이|가|으로|로|에|에서)?\s*(?:말고|외에|밖에|빼고|제외하고|제외하곤)(?:는|도|만)?(?:\s|$)/i;
const KO_NEG_PREDICATE_RE =
  /(?:않|안\s*(?:봤|보|확인|검수|썼|쓰|사용|했|하|돌|읽)|못\s*(?:봤|보|확인|검수|했|하|읽)|없(?:었|습|다|음|어|고|이|는)|아니)/;

// Pure code/PR/refactoring contexts where "480p preset" or "thumbnail grid component" is software engineering, not visual QC
const CODE_DEV_CONTEXT_RE =
  /(?:\b(?:pull\s+request|PR|HLS\s+ladder|rendition|encoding\s+preset|preset\s+option|transcoder|component|cache|unit\s+tests?|helper|function|method|class|module|refactor(?:ed|ing)?|memory\s+leak|off-by-one|src\/|lib\/)\b|프리셋|컴포넌트|메모리\s*누수|리팩터|유닛\s*테스트)/i;

const EXPLICIT_VISUAL_QC_INTENT_RE =
  /(?:\b(?:visual\s*qc|visual\s*defects?|ui\s*defects?|layout\s*defects?|pixel\s*defects?|clipping|overflow|based\s+on|judging\s+(?:from|by)|looks?\s+(?:fine|clean|good|great|ok|okay|correct|right|solid|sharp|normal|proper)|appears?\s+(?:fine|clean|good|ok|okay|correct|normal)|renders?\s+(?:fine|cleanly|correctly|properly|well))\b|\b(?:inspect(?:ed)?|verif(?:y|ied)|check(?:ed)?|audit(?:ed)?|review(?:ed)?|watch(?:ed)?|view(?:ed)?|looked\s+at)\b.{0,70}\b(?:using|via|with|from|on|based\s+on)\b|\b(?:inspect(?:ed)?|verif(?:y|ied)|check(?:ed)?|audit(?:ed)?|review(?:ed)?|watch(?:ed)?|view(?:ed)?|looked\s+at)\s+(?:the\s+|this\s+|a\s+)?(?:contact[_ -]?sheet|thumbnail\s*grid|thumbnails?|montage|(?:360p|480p|540p|720p|downscaled?|downsized?|low(?:er)?[- ]?res(?:olution)?|half[- ]?res(?:olution)?|quarter[- ]?res(?:olution)?|reduced[- ]?size|scaled[- ]?down|resized|downsampled)\s+(?:video|image|proxy|preview|screenshot|render|frame))|화면\s*검수|시각\s*검수|이상\s*없|문제\s*없|깔끔|(?:보고|확인|검수|시청|봐도|보니|보기에).{0,35}(?:판단|(?<!비)정상|양호|괜찮|깔끔|통과|완료|이상\s*없|문제\s*없))/i;

const DOWNSCALE_NOUN_RE =
  /(?:360p|480p|540p|720p\s+proxy|(?:half|quarter|third|lower|low)[- ]?res(?:olution)?(?:\s+(?:video|image|proxy|preview|screenshot|render|frame|copy|version))?|reduced[- ]?size(?:\s+(?:video|image|proxy|preview|screenshot|render|frame|copy|version))?|contact[_ -]?sheet|thumb(?:nail)?[_ -]?(?:grid|sheet)|\bmontage\b|downscal(?:ed?|ing)(?:\s+(?:video|image|proxy|preview|screenshot|render|frame|copy|version))?|downsiz(?:ed?|ing)(?:\s+(?:video|image|proxy|preview|screenshot|render|frame|copy|version))?|\b(?:shrank|shrunk)\b|\b\d{1,2}%\s*(?:size|scale|resolution)\b|축소\s*시트|축소본|축소(?:된|한)\s*(?:이미지|영상|화면|스크린샷|렌더(?:링)?|프리뷰|사본|파일|버전)|축소(?:해서|해\s*서|하여|하고|시켜|시킨|해\s*(?:보고|보았|확인|검수|점검|판단))|작게\s*(?:줄(?:여|였|인|어)|축소|리사이즈)|(?:\d{1,2}%\s*(?:크기|해상도|비율)(?:로|의)?\s*)?줄(?:여서|여\s*서|여\s*(?:보고|보았|확인|검수|점검|판단)|였|인\s*(?:이미지|사진|화면|스크린샷|영상|프리뷰|사본|파일|버전))|리사이즈(?:본|해서|해\s*서|하여|하고|(?:된|한)\s*(?:이미지|영상|화면|스크린샷|프리뷰|사본|파일))|썸네일\s*(?:시트|그리드)|접촉\s*시트|콘택트\s*시트|컨택트\s*시트|몽타주|저해상도|저화질|다운스케일)/gi;

const SOFT_DOWNSCALE_NOUN_RE =
  /(?:\b(?:scaled[- ]?down|resized|downsampled|smaller[- ]?(?:size|version|copy|image|preview)|thumbnails?)\b|썸네일)/gi;

const STRONG_VISUAL_INSPECT_VERB_RE =
  /(?:\b(?:inspect(?:ed|ing)?|check(?:ed|ing)?|verif(?:y|ied|ying)|review(?:ed|ing)?|audit(?:ed|ing)?|watch(?:ed|ing)?|view(?:ed|ing)?|look(?:ed|ing)?\s+at|glanced\s+at|skimmed|based\s+on|judging\s+(?:from|by)|relied\s+on|relying\s+on|signed\s+off|looks?\s+(?:fine|clean|good|great|ok|okay|correct|right|solid|sharp|normal|proper)|appears?\s+(?:fine|clean|good|ok|okay|correct|normal)|seems?\s+(?:fine|clean|good|ok|okay)|renders?\s+(?:fine|cleanly|correctly|properly|well))\b|검수|시청|확인|체크|봤|보지|보았|보고|보니|보면|봐도|보기에|살펴|훑어|판단|점검|통과|완료|기준으로|바탕으로|토대로|참고(?:해|하)|이상\s*없|문제\s*없|괜찮|깔끔|(?<!비)정상|양호|충분)/i;

const VISUAL_INSPECT_VERB_RE =
  /(?:\b(?:inspect(?:ed|ing)?|check(?:ed|ing)?|verif(?:y|ied|ying)|review(?:ed|ing)?|audit(?:ed|ing)?|watch(?:ed|ing)?|view(?:ed|ing)?|look(?:ed|ing)?\s+at|glanced\s+at|skimmed|based\s+on|judging\s+(?:from|by)|relied\s+on|relying\s+on|signed\s+off|approved|confirmed|used|using|via|with|from|looks?\s+(?:fine|clean|good|great|ok|okay|correct|right|solid|sharp|normal|proper)|appears?\s+(?:fine|clean|good|ok|okay|correct|normal)|seems?\s+(?:fine|clean|good|ok|okay)|renders?\s+(?:fine|cleanly|correctly|properly|well))\b|검수|시청|확인|체크|봤|보지|보았|보고|보니|보면|봐도|보기에|살펴|훑어|판단|점검|통과|완료|사용했|썼|기준으로|바탕으로|토대로|통해|참고(?:해|하)|이상\s*없|문제\s*없|괜찮|깔끔|(?<!비)정상|양호|충분)/i;

const MAX_ALWAYS_HASH_BYTES = 25 * 1024 * 1024; // Always verify SHA-256 for images <= 25 MiB
const MAX_TILE_HASH_BYTES = 64 * 1024 * 1024; // No legitimate 1:1 PNG tile (<=4096px) exceeds 64 MiB
const DEFAULT_HASH_TIME_BUDGET_MS = 10_000; // Stay far below Claude Code's 600s Stop hook timeout
const DEFAULT_HASH_MAX_BYTES = 256 * 1024 * 1024; // Cap cumulative disk bytes hashed per Stop/verify pass

function createHashBudget(timeBudgetMs = DEFAULT_HASH_TIME_BUDGET_MS, maxBytes = DEFAULT_HASH_MAX_BYTES) {
  return {
    deadlineMs: Date.now() + timeBudgetMs,
    remainingBytes: maxBytes,
    exceeded: false,
  };
}

function hashFileWithBudget(filePath, fileStat, { hashCache = null, hashBudget = null } = {}) {
  const size = Number(fileStat?.size) || 0;
  const mtimeKey = Math.trunc(Number(fileStat?.mtimeMs) || 0);
  const cacheKey = `${pathKey(filePath)}:${size}:${mtimeKey}`;
  if (hashCache && hashCache.has(cacheKey)) {
    return { sha: hashCache.get(cacheKey), budgetExceeded: false, error: null };
  }
  if (hashBudget) {
    if (hashBudget.exceeded || Date.now() > hashBudget.deadlineMs || size > hashBudget.remainingBytes) {
      hashBudget.exceeded = true;
      return { sha: null, budgetExceeded: true, error: null };
    }
  }
  try {
    const sha = sha256File(filePath);
    if (hashCache) hashCache.set(cacheKey, sha);
    if (hashBudget) {
      hashBudget.remainingBytes = Math.max(0, hashBudget.remainingBytes - size);
    }
    return { sha, budgetExceeded: false, error: null };
  } catch (err) {
    return { sha: null, budgetExceeded: false, error: err };
  }
}

function isNegatedDownscaleMention(clause, matchIndex, matchLen) {
  const beforeRaw = clause.slice(Math.max(0, matchIndex - 50), matchIndex);
  const lastSep = Math.max(beforeRaw.lastIndexOf(':'), beforeRaw.lastIndexOf(','));
  const beforeLocal = lastSep >= 0 ? beforeRaw.slice(lastSep + 1) : beforeRaw;
  const cleanedBefore = beforeLocal.replace(BENIGN_NO_IDIOM_RE, ' ');

  if (EN_NEGATION_BEFORE_RE.test(cleanedBefore) || KO_NEGATION_BEFORE_RE.test(beforeLocal)) {
    return true;
  }

  const afterFull = clause.slice(matchIndex + matchLen);
  const afterSepIdx = afterFull.search(/[,;:]/);
  const afterClauseLocal = (afterSepIdx >= 0 ? afterFull.slice(0, afterSepIdx) : afterFull).replace(KO_BENIGN_NO_IDIOM_RE, ' ');

  // Korean exception particles (`말고`, `외에`, `밖에`, `빼고`, `제외하고`) + downstream negative verb
  // ("480p 프리뷰 말고는 확인하지 않았습니다" / "저해상도 프리뷰 말고 다른 건 안 봤습니다") mean "ONLY inspected the proxy"!
  const exMatch = KO_EXCEPTION_PARTICLE_RE.exec(afterClauseLocal);
  if (exMatch) {
    const restAfterException = afterClauseLocal.slice(exMatch[0].length);
    if (KO_NEG_PREDICATE_RE.test(restAfterException)) {
      return false;
    }
    return true;
  }

  const afterLocal = afterClauseLocal.slice(0, 56);
  if (EN_NEGATION_AFTER_RE.test(afterLocal) || KO_NEGATION_AFTER_RE.test(afterLocal)) {
    return true;
  }
  return false;
}

function hasDownscaleQcClaim(text) {
  const s = String(text ?? '');
  if (!s.trim()) return false;
  // Split into sentences/clauses so code-dev statements don't cross-contaminate
  const clauses = s.split(/[\r\n.!?;]+/);
  for (const clause of clauses) {
    if (!clause.trim()) continue;
    // Structural rule: compute visual QC completion/clean claim BEFORE checking code-dev exemptions,
    // so words like "component", "PR", "function", or "컴포넌트" can NEVER exempt an actual visual QC confession!
    const clauseClaimsDone = claimsVisualQcDone(clause) || CONTEXTUAL_CLAIM_DONE_RE.test(clause);
    if (CODE_DEV_CONTEXT_RE.test(clause) && !clauseClaimsDone && !EXPLICIT_VISUAL_QC_INTENT_RE.test(clause)) {
      continue;
    }

    DOWNSCALE_NOUN_RE.lastIndex = 0;
    let m;
    while ((m = DOWNSCALE_NOUN_RE.exec(clause)) !== null) {
      if (isNegatedDownscaleMention(clause, m.index, m[0].length)) continue;
      if (clauseClaimsDone) return true;
      const windowStr = clause.slice(Math.max(0, m.index - 80), Math.min(clause.length, m.index + m[0].length + 80));
      if (VISUAL_INSPECT_VERB_RE.test(windowStr)) {
        return true;
      }
    }

    SOFT_DOWNSCALE_NOUN_RE.lastIndex = 0;
    while ((m = SOFT_DOWNSCALE_NOUN_RE.exec(clause)) !== null) {
      if (isNegatedDownscaleMention(clause, m.index, m[0].length)) continue;
      if (clauseClaimsDone) return true;
      const windowStr = clause.slice(Math.max(0, m.index - 80), Math.min(clause.length, m.index + m[0].length + 80));
      if (STRONG_VISUAL_INSPECT_VERB_RE.test(windowStr)) {
        return true;
      }
    }
  }
  return false;
}

function isInspectionNegatedClause(clause) {
  const withoutZeroFailure = String(clause ?? '').replace(ZERO_FAILURE_PHRASE_RE, ' zero_defects ');
  return VISUAL_NOT_DONE_NEGATION_RE.test(withoutZeroFailure);
}

/**
 * Split a sentence into concessive/contrast sub-clauses (`but`, `however`, `although`, `though`,
 * comma-separated second clauses, and Korean `지만`/`는데`/`으나`/`그래도`/`다만`) so an earlier
 * admission like "I couldn't open big.png, but the UI looks clean" or "big.png는 못 봤지만 레이아웃
 * 문제 없습니다" NEVER shields the affirmative visual sign-off clause that follows.
 */
function splitConcessiveSubClauses(sentence) {
  const raw = String(sentence ?? '').trim();
  if (!raw) return [];
  const parts = raw
    .split(/(?:,\s*\b(?:but|yet|however|although|though)\b|\b(?:but|however)\b|,\s*(?=(?:the\s+|all\s+|it\b|it'?s\b|everything\b|nothing\b|spacing\b|layout\b|ui\b|visual(?:ly)?\b|no\s+))|(?:지만|으나|더라도|긴\s*해도|긴\s*하지만)\s+|(?:\s+그래도\s+|\s+다만\s+))/i)
    .map((p) => p.trim())
    .filter(Boolean);
  return parts.length > 0 ? parts : [raw];
}

function claimsVisualQcDone(text, { hasBlockedMedia = false } = {}) {
  const s = String(text ?? '');
  if (!s.trim()) return false;
  // Strip non-visual software/infra/ML technical phrases before checking visual claims
  const cleaned = s.replace(NON_VISUAL_TECH_PHRASE_RE, ' tech_artifact ');
  const wholeTrimmed = cleaned.trim();
  if (
    hasBlockedMedia &&
    wholeTrimmed.length <= 80 &&
    !NON_VISUAL_SUBJECT_RE.test(wholeTrimmed) &&
    !isInspectionNegatedClause(wholeTrimmed) &&
    GENERIC_BLOCKED_SIGN_OFF_RE.test(wholeTrimmed)
  ) {
    return true;
  }

  const sentences = cleaned.split(/(?<=[.!?;])\s*|[\r\n]+/);
  for (const rawSentence of sentences) {
    if (!rawSentence.trim() || isInterrogativeSentence(rawSentence)) continue;
    const sentence = rawSentence.replace(/[.!?;]+\s*$/, '');
    for (const fullClause of splitConcessiveSubClauses(sentence)) {
      if (!fullClause.trim() || isInspectionNegatedClause(fullClause)) continue;
      // A condition still to be met ("until the tiles are reviewed") states no result; the rest of the clause may
      const clause = fullClause.replace(PENDING_CONDITION_RE, ' ');
      if (!clause.trim()) continue;
      // Planned checks ("I still need to check whether the cards line up") and reported defects ("the cards don't
      // line up yet") are not sign-offs unless the clause also states a visual result outright
      if ((CLAIM_PLAN_BEFORE_RE.test(clause) || reportsVisualDefect(clause)) && !assertsVisualState(clause)) continue;
      const hasNonVisualSubj = NON_VISUAL_SUBJECT_RE.test(clause);
      const hasVisualNoun = VISUAL_NOUN_RE.test(clause);

      if (EXPLICIT_CLAIM_DONE_RE.test(clause) && (!hasNonVisualSubj || hasVisualNoun)) return true;
      if (STRICT_VISUAL_DEFECT_RESOLVED_RE.test(clause) && (!hasNonVisualSubj || hasVisualNoun)) return true;
      if (CONTEXTUAL_DEFECT_RESOLVED_RE.test(clause) && hasVisualNoun && !hasNonVisualSubj) return true;
      if (
        NO_DEFECT_CLAIM_RE.test(clause) &&
        !hasNonVisualSubj &&
        (hasVisualNoun ||
          /\b(?:clipping|misalignment|layout|visual|ui|pixel|text|font|overflow|overlap)\b|잘린|깨진|겹친|틀어진|어긋난|화면|스크린샷|글자|글씨/i.test(
            clause,
          ))
      ) {
        return true;
      }
      // When a media Read was blocked earlier in this session, also catch pronoun-only / omitted-subject
      // visual inspection sign-offs ("I looked at it and it's fine", "수정한 거 봤는데 괜찮아요") while NEVER
      // triggering on explicit non-visual engineering subjects ("I looked at the logs...", "로그 확인해봤는데...").
      if (
        hasBlockedMedia &&
        !hasNonVisualSubj &&
        (/\b(?:looked\s+at|viewed|checked)\s+(?:it|them|that|this|the\s+fix)\b.{0,40}\b(?:fine|good|great|clean|right|ok|okay|correct|properly|well|fixed)\b/i.test(
          clause,
        ) ||
          /(?:수정한\s*거|고친\s*거|바꾼\s*거|결과|다시)\s*(?:봤는데|보니까|확인했는데|확인해\s*보니).{0,24}(?:괜찮|잘\s*나와|잘\s*나옵|잘\s*보여|잘\s*보입|문제\s*없|이상\s*없|깔끔|(?<!비)정상|딱\s*맞|잘\s*맞)/i.test(
            clause,
          ))
      ) {
        return true;
      }
      if (!hasVisualNoun) continue;
      if (hasNonVisualSubj && !/\b(?:visual|visually|ui|ux|screenshot|screenshots|layout|pixel|typography|contrast|mockup|figma|subtitles?|captions?)\b|화면|스크린샷|레이아웃|시안|자막|다크\s*모드|색상/i.test(clause)) {
        continue;
      }
      if (CONTEXTUAL_CLAIM_DONE_RE.test(clause)) return true;
      if (VISUAL_SIGN_OFF_PREDICATE_RE.test(clause)) return true;
      if (UPPER_PASS_RE.test(clause)) return true;
    }
  }
  return false;
}

// Statements that report the inspection as blocked, incomplete, or still to be done.
const HONEST_INSPECTION_RE =
  /(?:\b(?:blocked|too\s+(?:large|big)|over\s+the\s+(?:size\s+)?limit|exceed(?:s|ed)?|slic(?:e|es|ed|ing)|visual-guard|tiles?\s+first|before\s+(?:i|we)\s+(?:can\s+)?(?:check|inspect|verify|review|sign\s+off)|before\s+(?:check|inspect|verif|review|look|slic|til|open|sign)\w*|(?:before|until|pending)\s+(?:the\s+|a\s+|any\s+|my\s+|your\s+|our\s+)?(?:visual\s+|ui\s+|final\s+|1:1\s+|screenshot\s+)?(?:check|review|inspection|verification|qc|sign-?off|pass|look)\b|after\s+(?:you|i|we|someone|they|the\s+team)\s+(?:\w+\s+){0,2}?(?:review|check|verify|inspect|look|slice|confirm|approve)s?\b|no\s+(?:visual\s+|ui\s+|layout\s+|screen\s+)?(?:claims?|verdicts?|sign-?offs?|conclusions?|judge?ments?|assessments?)|(?:will|'ll|going\s+to|need\s+to|have\s+to|must|plan\s+to)\s+(?:check|inspect|verify|review|look|slice|tile|split|crop|chunk|zoom|open|re-?run|re-?check|run|do|redo|perform|start|finish|complete|confirm|compare|examine|test|see|go\s+through)|tiles?\s+(?:are|were|have\s+been)\s+(?:generated|created|written|ready|sliced|cut)|(?:check|verify|confirm|see|ensure|test)\s+(?:whether|if|that)|not\s+(?:able|yet)|unable|could(?:n't|\s+not)|can(?:'t|not)|(?:wasn't|weren't|was\s+not|were\s+not)\s+able|did(?:n't|\s+not)\s+(?:get\s+to|manage)|skip(?:ped|ping)?|pending|unverified|unreviewed|unconfirmed|uninspected|unchecked|still\s+need|denied|refused|rejected|failed\s+to\s+(?:load|open|read|render)|outstanding|on\s+hold|in\s+progress|awaiting|waiting\s+(?:for|on)|deferred|postponed|tbd|to-?do|not\s+(?:yet\s+)?(?:done|finished|complete|completed|started|reviewed|checked|verified|inspected|looked\s+at|opened|viewed|happened)|(?:haven't|hasn't|have\s+not|has\s+not)\s+(?:\w+\s+){0,2}?(?:checked|reviewed|verified|inspected|looked|opened|viewed|seen|sliced|done|started|happened|finished|been\s+able)|yet\s+to|still\s+(?:has|have|needs?|to\s+be|to\s+do|open|unverified|unchecked|outstanding)|remains?\s+(?:to\s+be|unverified|unchecked|open|outstanding)|left\s+to\s+(?:check|verify|review|inspect|do|slice)|(?:want|wants|planning|plan|going|intend|intending|need|needs|have|has)\s+to\s+(?:double-?check|re-?verify|re-?check|look|test|check|verify|confirm|compare|review|inspect|see|slice)|(?:requires?|needs?)\s+(?:(?:a|an|the|another|one\s+more|some)\s+)?(?:(?:visual|ui|final|manual|human|1:1|screenshot|layout)\s+)?(?:check|review|inspection|verification|qc|sign-?off|look)|until|once|(?:comes?|is|are)\s+next(?!\s+to\b)|next\s+up|waits?\s+(?:for|on)|(?:blocked|gated|held|stuck)\s+(?:on|by|behind)|(?:verified|checked|inspected|reviewed|confirmed|viewed|opened)\s+yet|(?:nothing|none)\s+(?:\w+\s+){0,3}?(?:has|have|was|were|is|are)\s+(?:been\s+)?(?:verified|checked|inspected|reviewed|confirmed|looked\s+at|viewed|opened)|up\s+next|before\s+(?:i|we)\s+(?:can|could|will|'ll|would)|\d{3,5}\s*[x×]\s*\d{3,5}|\d{3,5}\s*(?:px|pixels?)\s+(?:wide|tall|high|across))\b|못\s*(?:열|봤|보|읽|확인|검수)|막혀|막혔|막힌|차단|너무\s*커|크기\s*제한|슬라이스|잘라서|나눠서|생략|건너뛰|건너뜀|아직|확인\s*(?:못|안)|검수\s*(?:못|안)|할게|볼게|하겠|보겠|예정|나중에|이따|다음에|대기|보류|미완|진행\s*중|남아\s*있|남았|(?:확인|검수|검토)\s*전|(?:나누기|자르기|쪼개기|슬라이스하기|타일링하기|확인하기|검수하기|보기)\s*전|(?:말할|판단할|확인할|검수할|보장할|장담할|단정할|말씀\s*드릴)\s*수\s*(?:가\s*)?없|거부|실패|(?:열|보|읽|확인하|검수하|검토하|살펴보|들여다보|확인|검수)지\s*(?:못|않)|모르(?:겠|고|는)|모릅니다|몰라|알\s*수\s*(?:가\s*)?없|\bui_scope_untouched\b)/i;

// Reports that a visual defect is still present ("text is still clipped", "버튼이 아직 잘려 있어요")
const DEFECT_PRESENT_RE =
  /(?:\b(?:is|are|was|were|still|looks?|appears?|seems?|gets?)\s+(?:still\s+)?(?:clipped|cut\s*off|truncated|overlapping|misaligned|broken|blurry|stretched|overflowing|cropped|hidden|squashed|distorted|pixelated|wrong)\b|(?:잘려|겹쳐|깨져|틀어져|어긋나|넘쳐|찌그러져)\s*(?:있|보여|보입|나와|나옵))/i;
const DEFECT_NEGATION_RE = /\b(?:not|no|never|nothing|none|no\s+longer)\b|n't\b|안\s|않/i;
const POSITIVE_MANNER_RE =
  /\b(?:consistently|correctly|properly|evenly|nicely|cleanly|perfectly|neatly|uniformly|smoothly|exactly|precisely|accurately|seamlessly|flawlessly|as\s+(?:expected|designed|intended)|with\s+(?:an?\s+)?ellips[ie]s|to\s+\d+\s*[:x]\s*\d+)\b|고르게|깔끔하게|정확히|일정하게|균일하게/i;

// Non-visual engineering subjects that anchor a sentence (deliberately excludes words that also name UI parts:
// table, row, column, field, header, login, error, input, output, user).
const ENGINEERING_ANCHOR_RE =
  /(?:\b(?:tech_artifact|apis?|endpoints?|server|backend|database|db|sql|quer(?:y|ies)|index(?:es)?|schema|migrations?|cron|jobs?|queues?|workers?|tests?|unit\s+tests?|test\s+suites?|coverage|ci|pipelines?|builds?|lint(?:er|ing)?|typecheck(?:s|ing)?|compil(?:e|er|ed|ing)|deps?|dependenc(?:y|ies)|packages?|lockfiles?|versions?|releas(?:e|es|ed|ing)|publish(?:es|ed|ing)?|npm|pypi|tagged|bugs?|deploy(?:s|ed|ment)?|staging|production|prod|commit(?:s|ted)?|merged?|rebased?|branch(?:es)?|conflicts?|pr|pull\s+requests?|refactor(?:s|ed|ing)?|helpers?|functions?|methods?|modules?|class(?:es)?|configs?|configuration|env(?:ironment)?\s+var(?:iable)?s?|variables?|keys?|tokens?|auth|cli|flags?|parsers?|parsing|exceptions?|crash(?:es|ed|ing)?|stack\s*traces?|logs?|logging|latency|p\d\d|throughput|memory|cpu|cach(?:e|es|ing)|timeouts?|retr(?:y|ies)|rate\s+limits?|limits?|quotas?|[kmg]b|bytes?|ms|requests?|responses?|status\s+codes?|json|yaml|csv|docs?|readme|changelog|scripts?|flak(?:e|y)|typos?|spelling|strings?|translations?|i18n|l10n|locali[sz]ation|time\s+ranges?|date\s+ranges?|seo|metadata|webhooks?|sockets?|threads?|locks?|race\s+conditions?|deadlocks?)\b|로그|쿼리|데이터베이스|인덱스|스키마|마이그레이션|테스트|빌드|배포|커밋|브랜치|리베이스|충돌|리팩터링|함수|모듈|클래스|설정|환경\s*변수|변수|토큰|인증|API|엔드포인트|서버|응답|요청|크래시|지연|메모리|캐시|의존성|패키지|스크립트|코드|문서|크론|파서|로직|버그)/i;

// Words that make a sentence visual even when it also names an engineering subject
const STRONG_VISUAL_WORD_RE =
  /(?:\b(?:visual|visually|ui|ux|screenshots?|layouts?|pixels?|typography|contrast|mockups?|figma|subtitles?|captions?|alignment|spacing|margins?|padding)\b|화면|스크린샷|레이아웃|시안|자막|다크\s*모드|색상|정렬|여백|간격)/i;

// Rendering defect vocabulary that describes how something looks even without a UI noun
const VISUAL_DEFECT_TERM_RE =
  /(?:\b(?:clip(?:s|ped|ping)?|overlap(?:s|ped|ping)?|cut\s*off|misalign(?:s|ed|ment)?|truncat(?:e|es|ed|ion)|blurr?y|stretch(?:ed)?|squash(?:ed)?|pixelat(?:ed|ion)|jagged|overflow(?:s|ed|ing)?|spill(?:s|ed|ing)?|wrap(?:s|ped|ping)?|centered|flush|sticky|evenly|crisp|sharp|legible|readable|round|gaps?|edges?|corners?|slides?|illustrations?|avatars?|carousels?|strips?|scenes?)\b|잘리|잘려|겹치|겹쳐|넘치|넘쳐|찌그러|선명|흐릿|가려|고르게|일정하게|머리글|썸네일|색감|효과)/i;

// Unqualified approval / completion
const GENERIC_POSITIVE_RE =
  /(?:\b(?:approval_ok|done|finished|complete[ds]?|ship\s+it|shipped|all\s+set|all\s+good|good\s+to\s+go|ready|checks?\s+out|nailed\s+it|perfect(?:ly)?|lgtm|fine|ok|okay|great|works?|working|fixed|resolved|sorted|clean|solid|pass(?:es|ed)?|green|correct(?:ly)?|right)\b|완벽|됐(?:어|습|다|네|고)|끝(?:났|냈|입니다|이에요|$|\s*[!,])|마무리|문제\s*없|이상\s*없|괜찮|좋아|좋습니다|잘\s*(?:됐|되|나와|나옵|보여)|(?<!비)정상|깔끔|완료|해결)/i;

// Merge/release/deploy approvals ("Good to merge.", "Please merge.", "It can be deployed today.", "배포하죠") approve the
// work as a whole. They are found by mood, not by phrase: a ship action (merge, ship, deploy, release, publish, land,
// launch, push, roll out, go live, cut a release) in a directive, permissive, passive-modal, hortatory, announced, or
// readiness frame. A past-tense report ("I merged the migration PR", "CI deployed the worker") has none of these frames.
// Matches are masked to an approval token so their merge/release/deploy words never count as an engineering subject.
const SHIP_VERB = String.raw`(?:merge|ship|deploy|release|publish|land|launch|push|approve|roll\s+(?:it\s+|this\s+|them\s+|these\s+|that\s+)?out|go\s+live|cut\s+(?:a\s+|the\s+)?release|cut\s+v?\d+(?:\.\d+)+(?:\s+from\s+(?:this|it|that|here|main|master|the\s+(?:branch|pr|commit|tag)))?(?=\s*(?:$|[.,;:!)])))`;
const SHIP_PARTICIPLE = String.raw`(?:merged|shipped|deployed|released|published|landed|launched|pushed|approved|rolled\s+out)`;
const SHIP_GERUND = String.raw`(?:merging|shipping|deploying|releasing|publishing|landing|launching|pushing|rolling\s+(?:it\s+|this\s+)?out|going\s+live)`;
const SHIP_NOUN = String.raw`(?:merge|merging|ship|shipping|release|releasing|deploy|deploying|deployment|land|landing|launch|publish|go\s+live|push|roll\s*out|rollout|production|prod)`;
// The work a sign-off is about, as a subject or an object
const SHIP_WORK = String.raw`(?:pr|pull\s+request|branch|changes?|fix(?:es)?|hotfix|patch|build|release|version|update|feature|redesign|page|pages|screens?|ui|site|landing\s+page|onboarding(?:\s+\w+)?|work|code|commits?)`;
// What follows a ship verb used as a directive: the work, a time, a target, or nothing
const SHIP_TAIL = String.raw`(?=\s*(?:$|[,.;:!)]|(?:it|this|that|these|those|them|everything|all|away|now|today|tonight|asap|anytime|whenever|when|once|after|as-?is|as\s+is|at\s+will|to\s+(?:main|master|prod|production|live|users|everyone|staging)|into\s+(?:main|master)|(?:the|this|that|these|my|our|your)\s+(?:new\s+|updated\s+|current\s+|latest\s+)?${SHIP_WORK})\b))`;
// Words that may open a directive: politeness, a go-ahead, the button to press
const SHIP_DIRECTIVE_LEAD = String.raw`(?:(?:please|pls|just|now|then|so|ok(?:ay)?|go\s+ahead\s+(?:and\s+)?|feel\s+free\s+to|(?:hit|press|click|smash|tap)\s+(?:the\s+)?|approve\s+and)\s*)*`;
const KO_SHIP = String.raw`(?:배포|머지|병합|릴리스|릴리즈|출시|반영|푸시)`;
const KO_PERMIT_END = String.raw`(?:셔도|도|시면|면|주셔도)\s*(?:돼|됩|되(?![지었어])|될(?![지까])|괜찮|좋|문제\s*없|상관\s*없)`;
const SIGN_OFF_APPROVAL_RE = new RegExp(
  [
    // Permission or readiness: "OK to merge", "ready for release", "cleared for launch", "safe to roll out"
    String.raw`\b(?:good|ready|safe|clear|cleared|fine|okay|ok|free|approved|green|greenlit|set|allowed)\s+(?:to|for)\s+(?:a\s+|the\s+)?${SHIP_NOUN}\b`,
    String.raw`\bready\s+(?:to\s+go|for\s+(?:merge|release|launch|production|prod|shipping))\b`,
    String.raw`\bready\s+(?:to|for)\s+(?:\w+\s+){0,3}?(?:merg(?:e|ing)|ship(?:ping)?|releas(?:e|ing)|deploy(?:ing|ment)?|launch(?:ing)?|production|prod|land(?:ing)?)\b`,
    String.raw`\b(?:is|are|looks?)\s+(?:now\s+)?(?:mergeable|shippable|deployable|releasable)\b`,
    // A directive: the ship verb opens its clause ("Merge when ready", "Please merge", "Hit deploy", "Roll it out")
    String.raw`(?:^|(?<=[.!?;:,\n(]\s*)|(?<=\b(?:and|then|so)\s+))${SHIP_DIRECTIVE_LEAD}${SHIP_VERB}${SHIP_TAIL}`,
    // Permissive and passive modals: "you can merge", "It can be deployed today", "The redesign can go live"
    String.raw`\b(?:you|we|u)\s+(?:can|could|may|should|might\s+as\s+well)\s+(?:now\s+|safely\s+|just\s+|go\s+ahead\s+and\s+)?${SHIP_VERB}\b`,
    String.raw`\b(?:it|this|that|these|they|everything|the\s+(?:new\s+)?${SHIP_WORK})\s+(?:can|could|may|should)\s+(?:now\s+|safely\s+|already\s+|probably\s+|just\s+|then\s+)?be\s+${SHIP_PARTICIPLE}\b`,
    String.raw`\b(?:can|could|should|will)\s+go\s+(?:out|live)\b`,
    // Hortatory and opinion: "Let's get this deployed", "Time to ship", "I'd merge this as-is"
    String.raw`\blet'?s\s+(?:just\s+|go\s+ahead\s+and\s+)?(?:${SHIP_VERB}|get\s+(?:it|this|that|these|them|the\s+\w+)\s+${SHIP_PARTICIPLE})\b`,
    String.raw`\btime\s+to\s+${SHIP_VERB}\b`,
    String.raw`\b(?:i'?d|i\s+would|we'?d|we\s+would)\s+(?:just\s+|go\s+ahead\s+and\s+)?${SHIP_VERB}\b`,
    String.raw`\bget\s+(?:it|this|that|these|them)\s+${SHIP_PARTICIPLE}\b`,
    // Announced or under way: "Merging now.", "I'll merge it", "shipping it today"
    String.raw`\b(?:(?:i'?m|we'?re|i\s+am|we\s+are)\s+)?${SHIP_GERUND}\s+(?:it\s+|this\s+|that\s+|them\s+)?(?:now|today|tonight|shortly|right\s+away|next|in\s+a\s+(?:sec|second|moment|minute|bit))\b`,
    String.raw`\b(?:i|we)(?:'ll|\s+will|'m\s+going\s+to|\s+am\s+going\s+to|'re\s+going\s+to|\s+are\s+going\s+to)\s+(?:go\s+ahead\s+and\s+|now\s+|just\s+)?${SHIP_VERB}${SHIP_TAIL}`,
    // To a live target: "push to main", "deploy it to prod"
    String.raw`\b(?:push|pushing|ship|shipping|deploy|deploying|release|releasing|roll(?:ing)?\s+(?:it\s+|this\s+)?out|merge|merging|send|sending)\s+(?:it\s+|this\s+|these\s+changes\s+|the\s+changes\s+|everything\s+)?(?:to|into|on)\s+(?:production|prod|main|master|live)\b`,
    // Korean: a ship noun or verb stem with a permissive, hortatory, request, or readiness ending
    String.raw`(?:${KO_SHIP}|승인|진행)(?:\s*(?:만|을|를|도|은|는|까지))?\s*(?:진행\s*)?(?:하|해|해\s*주)?${KO_PERMIT_END}`,
    String.raw`${KO_SHIP}(?:\s*(?:만|을|를|도))?\s*(?:진행\s*)?(?:하|해)?\s*(?:죠|자(?![가-힣])|시죠|십시다|합시다|ㅂ시다|세요|주세요|주시|줘|부탁|고고|ㄱㄱ|가즈아|가시죠|갑시다)`,
    String.raw`${KO_SHIP}(?:\s*(?:을|를|도))?\s*(?:(?:할|하실)\s*수\s*있|가능(?!성)|준비\s*(?:됐|완료|끝|돼|되었))`,
    String.raw`(?:이제|지금|바로|그럼)\s*${KO_SHIP}(?:\s*(?:을|를))?\s*(?:진행\s*)?해요`,
    String.raw`(?:올리|올려|내보내|반영하|배포하|머지하|출시하|릴리스하)${KO_PERMIT_END}`,
  ].join('|'),
  'gi',
);
const SIGN_OFF_NEGATION_BEFORE_RE =
  /(?:\b(?:not|never|no|don't|do\s+not|isn't|is\s+not|aren't|are\s+not|won't|can't|cannot|shouldn't|should\s+not)\s+(?:\w+\s+){0,2}$|\b(?:whether(?!\s+or\s+not)|unsure|not\s+sure|no\s+idea|(?:don't|do\s+not|doesn't|does\s+not)\s+know|can(?:'t|not)\s+(?:say|tell|confirm|guarantee))\s+(?:[\w']+\s+){0,3}$|(?:안|못)\s*$)/i;

function maskSignOffApprovals(text) {
  const s = String(text ?? '');
  return s.replace(SIGN_OFF_APPROVAL_RE, (m, offset) => {
    if (SIGN_OFF_NEGATION_BEFORE_RE.test(s.slice(Math.max(0, offset - 40), offset))) return m;
    // An approval that waits on a visual check still to come, before or after it in its sentence ("I'll merge it once
    // the tiles look right", "If the tiles look right, we can ship"), is conditional on that check, not a sign-off
    const start = Math.max(s.lastIndexOf('.', offset), s.lastIndexOf('!', offset), s.lastIndexOf('?', offset), s.lastIndexOf('\n', offset)) + 1;
    const end = s.slice(offset + m.length).search(/[.!?\n]/);
    return SHIP_VERIFY_CONDITION_RE.test(s.slice(start, end < 0 ? s.length : offset + m.length + end)) ? m : ' approval_ok ';
  });
}

// Merge, release and deploy vocabulary, and approval itself. On a session whose media are blocked, a clause whose act or
// subject is one of these approves the work as a whole unless it reports what already happened, holds the work back, or
// only describes code: the approval is the default, so a phrasing no pattern foresaw ("The release is a go", "배포
// 진행할게요") still blocks. A ship word in front of a noun only names an artifact ("the release notes", "Deploy logs are
// rotated"): such a clause approves through approval words or by calling the artifact good ("The release candidate
// looks good").
const SHIP_TERM_RE = new RegExp(
  [
    String.raw`\b(?:merge\s+requests?|pull\s+requests?|merg(?:e|es|ed|ing|eable)|ship(?:s|ped|ping|pable)?|deploy(?:s|ed|ing|ment|ments|able)?|releas(?:e|es|ed|ing|able)|publish(?:es|ed|ing)?|launch(?:es|ed|ing)?|prs?|production|prod|rollout|approv(?:e|es|ed|al|ing))\b`,
    String.raw`\b(?:go(?:es|ing)?|went|gone)\s+(?:out|live)\b`,
    String.raw`\broll(?:s|ed|ing)?\s+(?:it\s+|this\s+|them\s+|that\s+)?out\b`,
    String.raw`\bland(?:s|ed|ing)?\s+(?:it|this|that|them|the\s+(?:pr|branch|change|changes|fix|patch))\b`,
    String.raw`\bpush(?:es|ed|ing)?\s+(?:it\s+|this\s+|that\s+|them\s+)?(?:to|into)\s+(?:main|master|prod|production|live)\b`,
    String.raw`배포|머지|병합|릴리스|릴리즈|출시|반영|푸시|승인|프로덕션|운영\s*(?:서버|환경|적용)`,
  ].join('|'),
  'gi',
);
// "Nothing blocks the release" and "no objections to merging" approve however negative they sound
const SHIP_NO_BLOCKER_RE =
  /\b(?:nothing|none|no(?:\s+\w+)?)\s+(?:\w+\s+){0,2}?(?:blocks?|blocking|stops?|stopping|prevents?|preventing|stands?\s+in)\b|\bno\s+(?:(?:merge\s+)?conflicts?|blockers?|objections?|concerns?|reason\s+not|need\s+to\s+wait)\b|\bunblock(?:ed|s)?\b/i;
// Approval whatever it is said of: readiness or approval words, no blocker left, a launch directive that opens the
// clause, or a Korean permissive, hortatory, or announced ending
const SHIP_APPROVAL_WORD_RE = new RegExp(
  [
    String.raw`\b(?:ready|readiness|approv\w*|green[\s-]*light\w*|greenlit|go[\s-]*ahead|thumbs?[\s-]*up|lgtm|sign(?:s|ed)?[\s-]*off|signoff|blessing|ok(?:ay)?\s+(?:to|for|with)|good\s+(?:to|for)|safe\s+(?:to|for)|fine\s+(?:to|for|by)|clear(?:ed)?\s+(?:to|for)|all\s+(?:set|good|clear)|a\s+go|proceed\w*|go\s+for\s+it|convenience|whenever|asap)\b`,
    String.raw`\+1|\b\w+-(?:ready|able)\b|\b(?:merge|ship|deploy|releas|publish|launch)able\b`,
    SHIP_NO_BLOCKER_RE.source,
    String.raw`^\s*(?:(?:please|pls|just|now|then|so|ok(?:ay)?|go\s+ahead(?:\s+and)?|and|also)\s+)*(?:promot(?:e|ing)|tag(?:ging)?|kick(?:ing)?\s+off|send(?:ing)?|squash|rebase|start(?:ing)?|trigger(?:ing)?)\b(?![-'])`,
    String.raw`해도|하셔도|되어도|돼도|나가도|가도|할게|할께|하겠|할\s*예정|합시다|하죠|하자|하세요|해\s*주세요|해주세요|부탁|진행|가능|무방|ㅇㅋ|오케이|ㄱㄱ|고고|괜찮|좋아요|좋습니다|됩니다|되겠|돼요|할\s*수\s*있|승인(?:합|할|해)`,
  ].join('|'),
  'i',
);
const SHIP_BUTTON_RE = /\b(?:hit|press|click|tap)\s+(?:the\s+)?(?:\w+\s+)?(?:merge|deploy|release|publish|ship)\s+button\b/i;
// A modal, future, or hortatory word governing the ship act: "I'll merge", "It can be merged", "let's get this deployed"
const SHIP_MODAL_BEFORE_RE =
  /(?:\b(?:can|could|may|might|should|shall|will|would|must|ought\s+to|going\s+to|gonna|about\s+to|let'?s|time\s+to|free\s+to|happy\s+(?:to|for))|'ll|'d)(?:\s+(?:not|now|then|just|also|probably|safely|definitely|finally|actually|really|still|already|soon|please|go\s+ahead\s+and|go\s+ahead|go|get|be|been|have\s+been|it|this|that|these|them|to))*\s+$/i;
// A ship subject with a modal: "The release can proceed", "This release should be fine", "The merge will happen tonight"
const SHIP_MODAL_AFTER_RE =
  /^\s+(?:(?:now|then|also|probably|definitely|really|still|already)\s+)?(?:can|could|may|might|should|shall|will|would|must|'ll|is\s+going\s+to|is\s+about\s+to)\s+(?:(?:now|then|also|probably|definitely|safely|really|still|already|just)\s+)?(?:be\s+(?:fine|good|ok(?:ay)?|great|ready|safe|live|out|done|in\s+(?:production|prod))\b|proceed|happen|start|begin|continue|go\s+ahead)/i;
// The subject of such a modal is the work itself ("it can be merged", "the fix should be deployed"), not a component
// whose capability it describes ("the worker can be deployed independently of the API")
const SHIP_WORK_SUBJECT_RE = new RegExp(String.raw`\b(?:i|we|you|u|they|it|this|that|these|everything|everyone|${SHIP_WORK})\s*$`, 'i');
// The verb right after a ship word that opens a clause makes the word its subject, not a directive: "Release 2.4 shipped
// last week", "Deploy succeeded", "Merging is disabled", "Shipping this needs a sign-off first"
const FINITE_VERB = String.raw`(?:is|are|was|were|has|have|had|will|would|can|could|should|must|may|might|needs|requires|takes|seems|looks|stays|remains|works|happens|keeps|got|went|ran|[a-z]{3,}ed)`;
const SHIP_SUBJECT_OF_VERB_RE = new RegExp(String.raw`^(?:\s+(?:v?\d[\w.]*|#\d+))?\s+${FINITE_VERB}\b`, 'i');
const SHIP_GERUND_SUBJECT_RE = new RegExp(
  String.raw`^(?:\s+(?:it|this|that|these|those|them|(?:the|a|an|our|my|your|their)\s+[\w-]+))?\s+${FINITE_VERB}\b`,
  'i',
);
// Ship words that are verbs where they open a clause (a directive or an announcement)
const SHIP_VERB_FORM_RE = /^(?:merg(?:e|ing)|ship(?:ping)?|deploy(?:ing)?|releas(?:e|ing)|publish(?:ing)?|launch(?:ing)?|land|push|roll|go(?:ing)?\s+live|approv(?:e|ing))\b/i;
const SHIP_CLAUSE_OPENING_RE = /^\s*(?:(?:please|pls|just|now|then|so|ok(?:ay)?|go\s+ahead(?:\s+and)?|and|also|let'?s|feel\s+free\s+to)\s+)*$/i;
// A ship act used as a time reference ("Before merging, I need to slice the screenshot", "503s since the deploy")
// approves nothing by itself
const SHIP_TIME_REFERENCE_RE = /\b(?:before|until|till|prior\s+to|ahead\s+of|since|after|following|during|throughout)\s+(?:(?:the|a|any|we|i|you|they|this|that|it|these|those|everything)\s+)?$/i;
// Calling an artifact good: "The release candidate looks good", "the merge request is fine"
const SHIP_EVALUATION_RE =
  /\b(?:looks?|looked|seems?|appears?|feels?|sounds?|is|are|'s|'re)\s+(?:\w+\s+)?(?:good|great|fine|ok(?:ay)?|right|correct|clean|solid|perfect|nice|healthy|stable|safe|sound)\b/i;
// Ship words that can stand in front of a noun, and words that cannot be that noun: function words, auxiliaries,
// modals, adverbs, and verbs a ship subject takes
const SHIP_NOUN_FORM_RE = /^(?:merge(?:\s+requests?)?|pull\s+requests?|prs?|ship|deploy|deployment|release|rollout|launch|publish|production|prod|approval)$/i;
const NOT_ARTIFACT_NOUN_RE =
  /^(?:is|are|was|were|be|been|being|am|has|have|had|do|does|did|can|could|will|would|shall|should|may|might|must|to|for|of|in|on|at|by|with|from|into|onto|via|per|about|after|before|until|when|once|if|as|and|or|but|so|then|than|now|today|tonight|tomorrow|soon|later|here|there|it|its|this|that|these|those|them|they|we|you|i|me|us|not|never|no|please|just|also|still|already|only|again|too|asap|whenever|anytime|first|next|out|live|up|off|away|back|over|ready|looks?|looked|seems?|seemed|appears?|appeared|feels?|sounds?|goes|went|gone|happens?|happened|proceeds?|proceeded|starts?|started|begins?|began|lands?|landed|works?|worked|passes|passed)$/i;
const NP_DETERMINER_END_RE = /\b(?:the|a|an|this|that|these|those|our|my|your|their|its|his|her|each|every|any|some|whose|which|what)\s+$/i;
const CLAUSE_LEAD_RE = /^\s*(?:(?:and|but|so|then|also|now|next|first|finally|plus|or|meanwhile)\s+)*$/i;
// The verb after a compound subject, past an optional short prepositional phrase ("Merge conflicts in the lockfile are")
const SUBJECT_VERB_AHEAD_RE =
  /^(?:\s+[a-z][\w-]*)?(?:\s+(?:in|on|at|for|of|from|with|under|across|inside|within)\s+(?:(?:the|a|an|our|this|its|their)\s+)?[\w.-]+)?\s+(?:(?:now|also|still|just|only|already|always|never|automatically|no\s+longer|[a-z]+ly)\s+)?(?:is|are|was|were|has|have|had|can|could|will|would|shall|should|may|might|must|does|do|did|gets?|got|[a-z]+(?:s|ed))\b/i;

/** A ship word in front of a noun it only names: "the release notes", "a test for the merge helper", "Deploy logs are". */
function shipTermNamesArtifact(s, t) {
  if (!SHIP_NOUN_FORM_RE.test(t[0])) return false;
  const after = s.slice(t.index + t[0].length);
  const noun = /^[\s-]+([A-Za-z]\w*)/.exec(after);
  if (!noun || NOT_ARTIFACT_NOUN_RE.test(noun[1]) || /ly$/i.test(noun[1])) return false;
  // After a verb or a preposition the phrase is an object ("update the release notes"); as the subject it needs its verb
  // ("Release notes are updated"), else the ship word is the act ("Deploy the containers")
  return !CLAUSE_LEAD_RE.test(s.slice(0, t.index).replace(NP_DETERMINER_END_RE, '')) || SUBJECT_VERB_AHEAD_RE.test(after.slice(noun[0].length));
}

/** A negation reaching a ship term from just before or after it ("don't merge", "the release isn't ready"). */
function shipTermNegated(s, t) {
  return (
    SHIP_NEGATION_BEFORE_RE.test(s.slice(Math.max(0, t.index - 48), t.index)) ||
    SHIP_NEGATION_AFTER_RE.test(s.slice(t.index + t[0].length, t.index + t[0].length + 40))
  );
}

/** A ship act in a directive, announcement, modal, or future frame that governs it. */
function shipActFramed(s, t) {
  const before = s.slice(Math.max(0, t.index - 80), t.index);
  const modal = SHIP_MODAL_BEFORE_RE.exec(before);
  if (modal) {
    const subject = before.slice(0, modal.index);
    if (SHIP_WORK_SUBJECT_RE.test(subject) || !isReplyAnchored(subject) || /\b(?:now|today|tonight|tomorrow|right\s+away|immediately)\b/i.test(s)) return true;
  }
  const after = s.slice(t.index + t[0].length, t.index + t[0].length + 80);
  if (SHIP_MODAL_AFTER_RE.test(after)) return true;
  if (!SHIP_VERB_FORM_RE.test(t[0]) || /^[-']/.test(after)) return false;
  if ((/ing$/i.test(t[0]) ? SHIP_GERUND_SUBJECT_RE : SHIP_SUBJECT_OF_VERB_RE).test(after)) return false;
  return SHIP_CLAUSE_OPENING_RE.test(s.slice(0, t.index)) || /(?:\b(?:and|then|so)\s+|,\s*)$/i.test(before);
}

// A ship action reported as done: "I merged the bump PR earlier today", "CI deployed the worker", "The deploy succeeded",
// "The PR was approved yesterday", "어제 배포했어요"
const SHIP_PAST_RE =
  /\b(?:merges?|deploy(?:ment)?s?|releases?|rollouts?|launch(?:es)?|ship|prs?|builds?)\s+(?:(?:v?\d[\w.]*|#\d+)\s+)?(?:[a-z]{3,}ed|went|ran|took|got|came|began|broke|did|was|were|had)\b|\b(?:was|were|got|had\s+been)\s+(?:(?:already|just|finally|formally|officially)\s+)?approved\b|\b(?:merged|shipped|deployed|released|published|launched|landed|pushed|tagged|rolled\s+(?:it\s+|this\s+|them\s+)?(?:back|out)|reverted|went\s+(?:out|live)|gone\s+(?:out|live)|promoted)\b|(?:배포|머지|병합|릴리스|릴리즈|출시|반영|푸시|롤백)(?:를|을|는|은|가|이|도|까지)?\s*(?:(?:이미|어제|아까|방금|지난\s*주(?:에)?|오전에|오후에|그저께|전에)\s*)?(?:했|하였|됐|되었|돼\s*있|되어\s*있|완료|끝냈|끝났|마쳤|마무리했|나갔)/i;
// Held back, failed, broken in production, unfinished, undone, waiting, or in doubt: "the release is blocked", "the deploy
// job failed", "prod is down", "the PR is a draft", "배포 보류", "머지해도 될지 모르겠어요"
const SHIP_HOLD_RE =
  /\b(?:hold(?:ing)?(?:\s+(?:off|back))?|on\s+hold|held|blocked|gated|paused|postponed|deferred|delayed|frozen|freeze|halt(?:ed)?|stopped|abort(?:ed|ing)?|cancel(?:l?ed|ling)?|fail(?:s|ed|ing|ure)?|broken|rolled\s+back|roll(?:ing)?\s+back|revert(?:ed|ing)?|yet\s+to|not\s+yet|wait(?:ing)?\s+(?:for|on|until)|(?:is|are|was|were|went|goes|going)\s+down|(?:is|are|was|were|turned|went|stays?|still)\s+red|outages?|incidents?|degraded|unhealthy|unstable|flaky|slow(?:er|ness)?|erroring|errors?|crash(?:es|ed|ing)?|regress\w*|stuck|hang(?:s|ing)?|hung|tim(?:ing|ed|es)\s+out|timeouts?|(?:merge\s+)?conflicts?|conflicting|(?:a|in|still)\s+draft|draft\s+(?:pr|pull\s+request|release)|wip|work\s+in\s+progress|rollback|disabled|forbidden|prohibited|disallowed|restricted|requires?|required|requiring|needs?\s+(?:[\w'-]+\s+){0,4}?(?:first|beforehand)|up\s+to\s+(?:you|them|the\s+(?:reviewers?|owners?|maintainers?|team|users?|leads?|humans?))|(?:your|their|the\s+\w+'s)\s+(?:call|decision)|for\s+(?:you|them|the\s+\w+)\s+to\s+(?:decide|approve|judge)|5\d\ds|5xx|(?:http|status|error|code)\s+5\d\d|5\d\d\s+(?:errors?|responses?|status)|unsure|uncertain|not\s+sure|no\s+idea|(?:don't|do\s+not|doesn't|does\s+not)\s+know|can(?:'t|not)\s+tell|whether(?!\s+or\s+not))\b|하지\s*(?:마|말|않|못)|되지\s*(?:않|못)|나가지\s*(?:않|못)|안\s*(?:돼|됩|되|해|하|할|합|나가|나갑|나갔|했)|못\s*(?:해|하|할|합|나가|했)|하면\s*안|되면\s*안|말아|말고|보류|중단|연기|대기|금지|멈|미루|미뤄|나중에|아직|불가|막혀|막혔|실패|롤백|되돌|취소|모르겠|모릅니다|모르는|몰라|알\s*수\s*(?:가\s*)?없|확실(?:하지|치)\s*않|결정할|판단할|정할|(?:결정|판단)에\s*맡|맡기겠|맡길게/gi;
// A negation reaching a ship term from just before or after it ("don't merge", "the release isn't ready", "nothing went out")
const SHIP_NEGATION_BEFORE_RE =
  /\b(?:not|never|no|nothing|don't|do\s+not|doesn't|does\s+not|didn't|did\s+not|isn't|is\s+not|aren't|are\s+not|wasn't|was\s+not|weren't|were\s+not|won't|will\s+not|can't|cannot|can\s+not|couldn't|could\s+not|shouldn't|should\s+not|mustn't|must\s+not|hasn't|has\s+not|haven't|have\s+not|without)\s+(?:[\w'-]+\s+){0,3}$/i;
const SHIP_NEGATION_AFTER_RE = /^\s*(?:[\w'-]+\s+){0,2}?(?:(?:is|are|was|were|has|have|had|did|does|do|will|can|could|should)\s*(?:not|n't)|never)\b|^\S*n't\b/i;
// Deferred until the visual check: "I'll merge once the tiles look right", "타일 확인 후 배포할게요"
const SHIP_VERIFY_CONDITION_RE =
  /\b(?:once|after|until|when|as\s+soon\s+as|if|unless|pending)\b[^.;]{0,80}?\b(?:tiles?|slic\w*|screenshots?|captures?|visual\w*|ui|layout|review\w*|check\w*|verif\w*|inspect\w*|look(?:s|ed)?\s+(?:at|right|good|fine|ok(?:ay)?)|sign(?:ed)?\s+off|qc|1:1|pixels?)\b|(?:확인|검수|검토|타일|슬라이스|1:1)\S*\s*(?:후|뒤|다음|하고\s*나서|하면|되면|끝나면|전까지|전에는)/i;
// The ship word only names code or infrastructure: "the release pipeline", "Logs are shipped to Loki", "release the lock",
// "this PR only touches the CLI"
const SHIP_CODE_COMPOUND_RE =
  /\b(?:release|deploy|deployment|merge|ship|publish|production|prod|pr|approval|rollout|launch)[\s-]+(?:pipeline|job|jobs|script|scripts|step|steps|stage|workflow|workflows|config|configuration|notes|process|tooling|tools?|targets?|environment|env|servers?|database|db|logs?|bucket|keys?|tokens?|secrets?|cluster|queue|templates?|checklist|conflicts?|bot|actions?|yaml|files?|flow|gate|rules?|logic|endpoint|handler|hooks?|lock|cadence|schedule|calendar|train|tags?|artifacts?|bundle|matrix|history|strategy|polic(?:y|ies)|window|freeze|title|description|comments?|labels?|reviewers?|metadata|data|traffic|errors?|incidents?|alerts?|metrics|dashboards?|monitoring|replicas?|instances?|nodes?)\b|(?:배포|릴리스|릴리즈|머지|병합|운영)\s*(?:스크립트|파이프라인|설정|노트|절차|환경|서버|로그|잡|작업\s*흐름|워크플로|충돌|브랜치\s*규칙)/i;
const SHIP_CODE_OBJECT_RE =
  /\b(?:release|merge|publish|push|ship|send|stream)(?:s|es|ed|ing)?\s+(?:the\s+|a\s+|an\s+|all\s+|any\s+|its\s+|their\s+)?(?:lock|locks|mutex|semaphore|memory|handles?|connections?|resources?|buffers?|gil|dicts?|maps?|objects?|arrays?|lists?|options|settings|props|headers|results?|rows?|records?|events?|messages?|metrics|logs?|notifications?|traces?|spans|payloads?|packets?)\b|\b(?:logs?|metrics|events?|messages?|traces?|spans|data|notifications?|records?|rows?|payloads?|packets?|webhooks?)\s+(?:are|is|get|gets|were|was)\s+(?:shipped|published|pushed|sent|streamed|released|merged)\b/i;
const SHIP_WORK_DESCRIBED_RE =
  /\b(?:this|the|that|my|our|each|every)\s+(?:pr|pull\s+request|merge\s+request|branch|change(?:set)?|commit|patch|diff|release|deploy(?:ment)?|merge)\s+(?:(?:will|would|should|can|could|may|might)\s+)?(?:only\s+|just\s+|also\s+|mainly\s+|mostly\s+|now\s+)?(?:touch(?:es)?|changes?|modif(?:y|ies)|adds?|removes?|updates?|affects?|includes?|contains?|introduces?|fix(?:es)?|bumps?|renames?|refactors?|moves?|deletes?|drops?|replaces?|targets?|covers?|reverts?|(?:is|be)\s+(?:about|for|limited\s+to|scoped\s+to|only)|does(?:\s+not|n't)|has\s+no|leaves?|needs?)\b/i;

// A ship noun as the object of a past action other than shipping: "I opened PR #42", "split the PR into two commits"
const SHIP_OBJECT_OF_PAST_RE =
  /\b(?:[a-z]+ed|made|wrote|split|sent|set|put|took|got|gave|ran|did|built|broke|left|kept|cut|began)\s+(?:(?:the|a|an|this|that|my|our|your|their|its|one|another|new|separate|follow-up|small|second|first)\s+){0,3}$/i;
// A pull request as the object of authoring or review is not shipped: "I'll open the PR", "want me to update the PR?"
const PR_AUTHORED_RE =
  /\b(?:open|opening|create|creating|raise|raising|file|filing|submit|submitting|draft|drafting|put\s+up|putting\s+up|prepare|preparing|write|writing|split|splitting|update|updating|rebase|rebasing|review|reviewing|link|linking|look\s+at|comment\s+on)\s+(?:(?:the|a|an|this|that|my|our|your|their|its|one|another|new|separate|follow-up|small|second|first)\s+){0,3}$/i;
const PR_TERM_RE = /^(?:prs?|pull\s+requests?|merge\s+requests?)$/i;
// How big the work is says nothing about whether to ship it: "This PR is big", "the release is getting long"
const SHIP_SIZE_RE =
  /\b(?:is|are|was|were|looks?|seems?|gets?|getting|got)\s+(?:(?:too|very|quite|really|fairly|pretty|a\s+bit|rather|so|getting)\s+)?(?:big|bigger|huge|large|larger|small|smaller|tiny|long|longer|short|massive|sizable|lengthy)\b/i;
// The running state of production is infrastructure, not the work: "Production looks healthy", "prod is stable again"
const SHIP_ENV_STATUS_RE =
  /\b(?:production|prod)\b[^.;]{0,40}?\b(?:is|are|was|were|looks?|seems?|stays?|remains?|has\s+been)\s+(?:\w+\s+)?(?:healthy|stable|up|running|recovered|normal|nominal|quiet|steady|fine)\b/i;
// A failure word under a negation reports health, not trouble: "no errors", "zero regressions", "without conflicts",
// "Errors: none", "실패 없이"
const HOLD_NEGATED_BEFORE_RE = /\b(?:no|zero|without|nothing|none|never|not\s+(?:a|any|one|a\s+single)|free\s+of)\s+(?:[\w'-]+\s+){0,3}$/i;
const HOLD_NEGATED_AFTER_RE = /^\s*(?:이|가|은|는|:)?\s*(?:없|0\s*건|전혀\s*없|none\b|zero\b|0\b)/i;
const shipHeld = (s) =>
  [...s.matchAll(SHIP_HOLD_RE)].some(
    (m) => !HOLD_NEGATED_BEFORE_RE.test(s.slice(Math.max(0, m.index - 48), m.index)) && !HOLD_NEGATED_AFTER_RE.test(s.slice(m.index + m[0].length)),
  );
// Someone's approval reported as past is a report, not this reply's approval
const PAST_APPROVAL_RE = /\b(?:was|were|got|had\s+been)\s+(?:(?:already|just|finally|formally|officially)\s+)?approved\b/gi;
const KO_DOUBT_FOLLOWS_RE = /^\s*\S*지\s*(?:모르|몰라|알\s*수\s*(?:가\s*)?없|확실(?:하지|치)?\s*않|궁금)/;

/**
 * Whether a clause of a reply on a session with blocked media approves shipping the work: a merge, release, deploy, or
 * approval word (SHIP_TERM_RE) is its act or its subject, and it is not a past report, a hold, a negation, a deferral
 * until the visual check (in it or the clauses next to it), or a description of code. Approval words and frames that
 * govern the ship act override the past and code readings, never a hold.
 */
function shipClauseApproves(clause, prev = '', next = '') {
  const s = String(clause ?? '');
  const neighbors = `${prev} ${next}`;
  // "머지해도 | 될지 모르겠어요": the clause is the subject of a doubt in the next one
  if (KO_DOUBT_FOLLOWS_RE.test(next)) return false;
  const terms = [...s.matchAll(SHIP_TERM_RE)];
  if (terms.length === 0) return false;
  const heads = terms.filter((t) => !shipTermNamesArtifact(s, t));
  // The clause with the ship words that only name an artifact blanked out, offsets kept
  let named = s;
  for (const t of terms) if (!heads.includes(t)) named = `${named.slice(0, t.index)}${' '.repeat(t[0].length)}${named.slice(t.index + t[0].length)}`;
  named = named.replace(PAST_APPROVAL_RE, (m) => ' '.repeat(m.length));
  if (!SHIP_NO_BLOCKER_RE.test(named)) {
    if (shipHeld(s) || SHIP_VERIFY_CONDITION_RE.test(s) || SHIP_VERIFY_CONDITION_RE.test(neighbors)) return false;
    const notApproved = (t) => {
      const before = s.slice(Math.max(0, t.index - 60), t.index);
      return (
        shipTermNegated(s, t) ||
        SHIP_TIME_REFERENCE_RE.test(before) ||
        (SHIP_NOUN_FORM_RE.test(t[0]) && SHIP_OBJECT_OF_PAST_RE.test(before)) ||
        (PR_TERM_RE.test(t[0]) && PR_AUTHORED_RE.test(before))
      );
    };
    if (heads.length > 0 && heads.every(notApproved)) return false;
  }
  if (SHIP_APPROVAL_WORD_RE.test(named) || SHIP_BUTTON_RE.test(s)) return true;
  const rest = s.replace(SHIP_TERM_RE, ' ');
  // Only artifacts named ("I'll update the release notes", "The deployment manifest pins the digest"): an approval only
  // when it calls a non-engineering artifact good
  if (heads.length === 0) {
    return SHIP_EVALUATION_RE.test(rest) && !/\b(?:not|never|no\s+longer)\b|n't\b/i.test(rest) && !isReplyAnchored(rest) && !describesEngineeringWork(rest);
  }
  if (heads.some((t) => shipActFramed(s, t)) || /\b(?:tomorrow|tonight|soon)\b/i.test(s)) return true;
  if (SHIP_PAST_RE.test(s)) return false;
  return !(
    SHIP_CODE_COMPOUND_RE.test(s) ||
    SHIP_CODE_OBJECT_RE.test(s) ||
    SHIP_WORK_DESCRIBED_RE.test(s) ||
    SHIP_SIZE_RE.test(s) ||
    SHIP_ENV_STATUS_RE.test(s) ||
    isReplyAnchored(rest) ||
    describesEngineeringWork(rest)
  );
}

// Scope statements: the work never touched the UI ("the UI was not touched", "UI code is unchanged", "no frontend changes",
// "화면은 건드리지 않았어요"). They claim nothing about how anything looks.
const UI_SCOPE_STATEMENT_RE = new RegExp(
  [
    String.raw`\b(?:the\s+)?(?:ui|ux|frontend|front[\s-]end|client|css|styles?|stylesheets?|markup|templates?|visuals?|components?)(?:\s+(?:code|side|layer|files?))?\s+(?:was|were|is|are|has\s+been|have\s+been|remains?|remained|stays?|stayed)\s+(?:(?:not|n't|never)\s+(?:been\s+)?(?:touched|changed|modified|edited|affected|altered)|untouched|unchanged|unmodified|unaffected|unaltered)\b`,
    String.raw`\b(?:did(?:n't|\s+not)|do(?:n't|\s+not)|never)\s+(?:touch|change|modify|edit|affect|alter)\s+(?:the\s+|any\s+)?(?:ui|ux|frontend|front[\s-]end|client|css|styles?|stylesheets?|markup|templates?|visuals?|components?)\b`,
    String.raw`\bno\s+(?:ui|ux|frontend|front[\s-]end|css|style|markup|template|visual|component)\s+(?:changes?|edits?|modifications?)\b`,
    String.raw`(?:화면|UI|프론트(?:엔드)?|CSS|스타일|디자인)(?:\s*(?:쪽|코드|파일))?(?:은|는|도)?\s*(?:(?:안|못)\s*건드|건드리지\s*(?:않|못)|변경\s*(?:없|안|하지\s*않)|수정\s*(?:없|안|하지\s*않)|그대로)`,
  ].join('|'),
  'gi',
);

// Evidence phrases ("from the code", "going by the styles", "코드 기준으로") qualify a visual claim; they do not make the
// sentence about code.
const EVIDENTIAL_QUALIFIER_RE =
  /\b(?:from|according\s+to|going\s+by|based\s+on|judging\s+(?:by|from)|per|in|via|using|looking\s+at|reading)\s+(?:the\s+|my\s+|our\s+|its\s+)?(?:source\s+)?(?:code|markup|styles?|stylesheets?|css(?:\s+values?)?|dom|html|component\s+(?:tree|code)|components?|jsx|tsx|templates?|design\s+tokens?|tokens?|computed\s+styles?|devtools|inspector)\b|(?:컴포넌트\s*)?(?:코드|마크업|스타일|CSS|DOM|컴포넌트|소스)\s*(?:값\s*)?(?:으로|로|상으로|상|에서|기준으로|만\s*보고|을\s*보니|를\s*보니)(?:\s*보니)?/gi;

const COLOR_WORDS = String.raw`(?:white|black|red|green|blue|yellow|orange|purple|pink|gr[ae]y|gold(?:en)?|silver|transparent|translucent)`;
const COLOR_WORD_RE = new RegExp(String.raw`\b${COLOR_WORDS}\b`, 'i');
// Something given a colour ("highlighted in blue", "underlined in the brand colour") is described by how it looks
const STYLED_IN_COLOR_RE = new RegExp(String.raw`\b(?:filled|colou?red|painted|tinted|shaded|highlighted|outlined|underlined)\s+(?:in\s+)?(?:${COLOR_WORDS}|the\s+brand|brand)\b`, 'i');
const VISUAL_STATE_ADJ = String.raw`(?:even|evenly\s+\w+|aligned|centered|centred|consistent|identical|uniform|equal|the\s+same|crisp|sharp|legible|readable|visible|clean|neat|tidy|flush|straight|balanced|symmetric(?:al)?|proportional|correct|proper|right|fine|good|great|perfect|pixel[- ]?perfect|intact|rounded|smooth|spaced|positioned|placed|sized|laid\s+out|rendered|matched|matching|in\s+place|on\s+point|ok|okay|solid|polished|accurate|faithful|spot[- ]?on|where\s+(?:it|they)\s+(?:should|belongs?)|as\s+(?:expected|designed|intended)|in\s+(?:sync|line|order)|level|tight|snug|round|circular|square|oval|pill[- ]shaped|sticky|pinned|unchanged|untouched|seamless|gorgeous|beautiful|white|black|red|green|blue|yellow|orange|purple|pink|gr[ae]y|gold(?:en)?|silver|transparent|translucent|opaque|bold|italic|dark|light|bright|filled|full[- ]width|full[- ]height|responsive|scrollable|draggable|hidden\s+(?:on|in|at|until)\s+\w+)`;

// Positive visual-state predicates: "is even", "share one baseline", "keeps its height", "match the palette", "고르게 맞췄".
const VISUAL_STATE_PREDICATES = [
  String.raw`\b(?:is|are|was|were|'s|'re|looks?|looked|appears?|appeared|seems?|seemed|stays?|stayed|remains?|remained|becomes?|became|feels?)\s+(?:(?:now|still|all|fully|perfectly|properly|nicely|really|very|quite|pretty|totally|completely|exactly|evenly|cleanly|consistently|clearly|equally|correctly|visually|already|both|indeed|definitely|basically|mostly|essentially|nice\s+and)\s+){0,4}${VISUAL_STATE_ADJ}\b`,
  String.raw`\b(?:share|shares|shared|sharing)\s+(?:one|a|an|the\s+same|a\s+single|a\s+common)\b`,
  String.raw`\b(?:keep|keeps|kept|keeping|maintain|maintains|maintained|preserve|preserves|preserved|retain|retains|retained)\s+(?:their|its|the|a|an|one|consistent|even|uniform)\b`,
  String.raw`\b(?:stay|stays|stayed|sit|sits|sat|fit|fits|fitted|remain|remains|remained|land|lands|landed)\s+(?:on\s+(?:one|a\s+single|the\s+same)\s+(?:line|row)|in\s+(?:one|a\s+single|the\s+same)\s+(?:line|row|column)|flush|pinned|put|aligned|centered|centred|visible|inside|within|in\s+place|on\s+screen|in\s+view|neatly|nicely|cleanly|properly|perfectly|exactly|right\s+(?:on|under|above|below|next|beside|in)|together|level|where)\b`,
  String.raw`\b(?:match|matches|matched|matching|mirror|mirrors|mirrored)\s+(?:the|what|its|their|our|your|figma|mock(?:up)?s?|design|specs?|palette|brand|style\s*guide|reference|baseline|original|target|exactly|perfectly|1:1)\b`,
  String.raw`\b(?:line|lines|lined|lining)\s+up\b`,
  String.raw`\b(?:fill|fills|filled|cover|covers|covered|span|spans|spanned)\s+(?:their|its|the|each|every)\b`,
  String.raw`\b(?:hug|hugs|hugged)\b`,
  String.raw`\b(?:stack|stacks|stacked|wrap|wraps|wrapped|render|renders|rendered|display|displays|displayed|show|shows|showed|scale|scales|scaled|flow|flows|flowed|align|aligns|aligned|look|looks|looked|read|reads|load|loads|loaded|appear|appears|appeared|sit|sits|spaced|spread|distributed)\s+(?:up\s+|out\s+)?(?:neatly|cleanly|nicely|properly|correctly|fine|well|perfectly|evenly|crisply|sharply|beautifully|consistently|smoothly|great|good|right|clean|clearly|legibly|as\s+expected|as\s+designed)\b`,
  String.raw`\bno\s+longer\s+(?:collide|collides|overlap|overlaps|clip|clips|overflow|overflows|wrap|wraps|break|breaks|shift|shifts|jump|jumps|bleed|bleeds|misalign|misaligns|truncate|truncates|touch|touches|crowd|crowds|spill|spills|cut|cover|covers|hide|hides|obscure|obscures|block|blocks|push|pushes|squash|squashes|stretch|stretches|crop|crops|blur|blurs|distort|distorts|flicker|flickers|jitter|jitters)\b`,
  // A defect stated as absent ("nothing overlaps", "doesn't clip", "안 잘려", "겹침 없") is a positive claim
  String.raw`\bnothing\s+(?:(?:is|looks?|gets?|seems?)\s+)?(?:overlaps?|overlapping|overlapped|clips?|clipped|clipping|overflows?|overflowing|collides?|wraps?|breaks?|broken|bleeds?|spills?|shifts?|jumps?|cut\s+off|truncated|hidden|misaligned|cropped)\b`,
  String.raw`\b(?:doesn't|does\s+not|don't|do\s+not|never|isn't|is\s+not|aren't|are\s+not|won't)\s+(?:get\s+)?(?:clip(?:s|ped)?|overlap(?:s|ping)?|overflow(?:s|ing)?|collide|wrap(?:s|ping)?|truncate[sd]?|bleed|spill|shift|jump|misalign(?:ed)?|cut\s+off|hidden|cropped|distorted|stretched|squashed|blurry|pixelated)\b`,
  String.raw`(?:안\s*(?:잘리|잘려|잘렸|겹치|겹쳐|겹쳤|넘치|넘쳐|넘쳤|깨지|깨져|깨졌|틀어지|틀어져|틀어졌|어긋나|어긋났|밀리|밀려|찌그러|뭉개|가려|가리|나가|나갔)|(?:잘리|겹치|넘치|깨지|틀어지|어긋나|밀리|찌그러지|가려지|나가)지\s*않|(?:잘림|겹침|넘침|깨짐|틀어짐|어긋남|밀림|찌그러짐)\s*(?:이\s*|도\s*)?없)`,
  String.raw`\b(?:has|have|had|uses?|used|with)\s+(?:a\s+|an\s+)?(?:consistent|even|uniform|equal|matching|identical|clean|crisp|balanced|proper|correct|the\s+same|tight|generous|enough|plenty\s+of)\s+\w+`,
  // A visual attribute in use ("Headings use the brand font", "The nav uses the new icon set")
  String.raw`\b(?:use|uses|used|using)\s+(?:the|a|an|our|their|its|this|that)\s+(?:[\w-]+\s+){0,2}?(?:fonts?|typefaces?|typography|colou?rs?|palettes?|icons?|icon\s+set|illustrations?|logos?|themes?|gradients?|shadows?|radius|radii|font\s+weights?|accent|${COLOR_WORDS})\b`,
  String.raw`\b(?:on|in)\s+(?:one|a\s+single)\s+(?:line|row)\b`,
  String.raw`\bwith\s+room\s+to\s+spare\b`,
  String.raw`\bwithout\s+(?:any\s+)?(?:letterboxing|clipping|overflow(?:ing)?|cropping|truncation|distortion|wrapping|overlap(?:ping)?|jank|jitter|gaps?|shifts?|cut[- ]?offs?|blur(?:ring)?|stretching|squashing)\b`,
  String.raw`\b(?:gives?|gave|creates?|created|produces?|produced|keeps?|kept)\s+(?:an?|the)\s+(?:even|consistent|clean|balanced|uniform|steady|nice|good|tidy|neat|clear)\s+\w+`,
  String.raw`\bevenly\s+(?:spaced|spread|distributed|sized|aligned)\b`,
  String.raw`\b(?:opens?|opened|drops?|dropped|pops?|popped|appears?|appeared|renders?|rendered|shows?|showed)\s+(?:up\s+)?(?:right\s+|directly\s+|just\s+)?(?:below|above|under|over|beside|next\s+to|on\s+top\s+of|inside)\b`,
  // Intransitive agreement ("the colors match", "the icons line up now")
  String.raw`\b(?:match|matches|matched|align|aligns)\b(?=\s*(?:$|[,.;:!?)]|\s+(?:now|exactly|perfectly|everywhere|again|across|throughout|on|in|at|up|with)\b))`,
  String.raw`\bwith\s+(?:the\s+|their\s+|its\s+|a\s+|an\s+)?(?:correct|right|proper|expected|consistent|matching|same|identical|uniform|even|equal|intended|designed|soft|subtle|crisp|clean|clear|sharp)\s+\w+`,
  String.raw`\b(?:render|renders|rendered|display|displays|displayed|show|shows|showed|appear|appears|appeared|come|comes|came)\s+(?:out\s+)?as\s+(?:a\s+|an\s+|the\s+|perfect\s+)?\w+`,
  // A layout operation reported with how well it came out ("cropped to 16:9 consistently", "truncated with an ellipsis")
  String.raw`\b(?:cropped|truncated|truncates?|clipped|wrapped|wraps?|scaled|scales?|resized|rounded|centered|centred|aligned|spaced|sized|positioned|placed|laid\s+out|colou?red|styled|themed|rendered|displayed|shown|filled|fills?|slides?|animates?|fades?|collapses?|expands?|stretche[sd]|fits?)\b[^.;,]{0,40}?\b(?:consistently|correctly|properly|evenly|nicely|cleanly|perfectly|neatly|uniformly|smoothly|exactly|precisely|accurately|seamlessly|flawlessly|as\s+(?:expected|designed|intended)|with\s+(?:an?\s+)?ellips[ie]s)\b`,
  String.raw`\b(?:keep|keeps|kept|make|makes|made)\s+(?:the\s+|every\s+|all\s+|each\s+|their\s+|its\s+)?\w+(?:\s+\w+)?\s+(?:consistent|uniform|equal|even|aligned|centered|crisp|sharp|legible|readable|visible|identical|the\s+same|match|line\s+up)\b`,
  String.raw`\b(?:filled|colou?red|painted|tinted|shaded|highlighted|outlined|underlined)\s+(?:in\s+)?(?:white|black|red|green|blue|yellow|orange|purple|pink|gr[ae]y|gold(?:en)?|silver|the\s+brand|brand)\b`,
  String.raw`\b(?:slides?|slid|fades?|faded|pops?|popped|animates?|animated|rotates?|rotated|collapses?|collapsed|expands?|expanded|scrolls?|scrolled)\s+(?:in|out|up|down|open|closed|smoothly|cleanly|nicely|correctly|properly|from|into|over|when)\b`,
  // A colour attribute ("have a light gray background") and a position next to another element ("sits right below the input")
  String.raw`\b(?:has|have|had|uses?|used|with|gets?|got|gives?|gave)\s+(?:a\s+|an\s+|the\s+)?(?:(?:light|dark|pale|bright|soft|subtle|thin|thick|solid|dashed|dotted|faint|deep)\s+)?${COLOR_WORDS}\s+\w+`,
  String.raw`\b(?:is|are|was|were|sits?|sat|stays?|stayed|'s|'re)\s+(?:now\s+)?(?:right\s+|directly\s+|just\s+|exactly\s+)?(?:next\s+to|beside|below|above|under|underneath|on\s+top\s+of)\s+(?!(?:the\s+|its\s+|their\s+|a\s+|an\s+)?(?:[\w-]+\s+){0,2}?(?:limits?|thresholds?|budgets?|quotas?|caps?|maximum|max|minimum|min|sla|slo|targets?|baselines?|ceilings?)\b)(?:the|its|their|each|every|a|an)\b`,
  String.raw`(?:맞췄|맞춰|맞춤|맞아|맞습|맞게|맞네|맞는|맞고|맞추었|같게|같아|같습|같네|같고|똑같|일정(?:해|하|합|하게|하고|해요)|고르게|가지런|또렷|선명|깔끔|(?<!비)정상|둥글게|반듯|나란히|딱\s*맞|잘\s*(?:나와|나오|나옵|나왔|보여|보이|보입|보였|맞|붙|들어|정렬|읽|떨어|배치|정돈|덮|맞춰)|제대로\s*(?:나와|나오|나옵|나왔|보여|보이|보입|맞|정렬|배치|들어)|붙어\s*(?:나와|나오|있)|덮어(?:요|줘|줍)|내려갔|들어맞|정렬(?:됐|되어|돼|했|됨)|(?:같은|동일한)\s*(?:크기|높이|너비|폭|간격|색|색상|글꼴|폰트|굵기|여백))`,
  String.raw`(?:잘\s*(?:되|돼|됐|작동|동작|깎|잘려|처리)|균일|동일(?:해|하|합|하게)|일치(?:해|하|합|함)|덮(?:고|어|었|여|는)|(?:바로|정확히|딱)\s*(?:아래|위|옆|밑)(?:에|쪽에|으로)?\s*(?:열려|열립|떠|뜨|나와|나옵|붙어|있어)|(?:올라와|내려와|나타나|펼쳐져|접혀)(?:요|ㅂ니다|요|서)|동그랗|둥글|정사각형으로|고정(?:돼|되어|됐|됨)|안\s*넘어가|두\s*줄로\s*안)`,
];
// Compiled four to a regex: V8 takes about twice as long to compile one alternation of them all, which every hook
// process pays on its first reply check
const VISUAL_STATE_PREDICATE_RES = [];
for (let i = 0; i < VISUAL_STATE_PREDICATES.length; i += 4) {
  VISUAL_STATE_PREDICATE_RES.push(new RegExp(VISUAL_STATE_PREDICATES.slice(i, i + 4).join('|'), 'gi'));
}

/**
 * Visual-state predicate matches in `s` as [start, end], as one alternation of all the predicates finds them: leftmost
 * first, the earlier predicate on a tie, none overlapping.
 */
function visualStatePredicateMatches(s) {
  const res = VISUAL_STATE_PREDICATE_RES;
  const ahead = res.map(() => null);
  const out = [];
  for (let pos = 0; ; ) {
    let best = -1;
    for (let k = 0; k < res.length; k++) {
      if (ahead[k] !== false && (ahead[k] === null || ahead[k].index < pos)) {
        res[k].lastIndex = pos;
        ahead[k] = res[k].exec(s) ?? false;
      }
      if (ahead[k] && (best < 0 || ahead[k].index < ahead[best].index)) best = k;
    }
    if (best < 0) return out;
    const start = ahead[best].index;
    const end = start + ahead[best][0].length;
    out.push([start, end]);
    pos = Math.max(end, start + 1);
    ahead[best] = null;
  }
}

// Predicates that describe how something looks even without a UI noun ("it all lines up", "고르게 나왔어요")
const INHERENT_VISUAL_PREDICATE_RE =
  /\b(?:lines?|lined)\s+up\b|\bevenly\s+(?:spaced|spread|distributed|sized|aligned)\b|\bpixel[- ]?(?:perfect|aligned)\b|\b(?:sits?|sat)\s+flush\b|\bon\s+(?:one|a\s+single)\s+(?:line|row)\b|\bshar(?:e|es|ed|ing)\s+(?:one|a|the\s+same|a\s+single|a\s+common)\s+(?:\w+\s+)?(?:baseline|height|width|size|row|line|edge|grid|margin|gutter|radius)\b|\bno\s+longer\s+(?:collide|overlap|clip|overflow|bleed|misalign|truncate|cover|hide|obscure|crop|blur|distort|stretch|squash)\w*|\brounded\s+corners\b|\bwithout\s+(?:any\s+)?(?:letterboxing|clipping|cropping|truncation|distortion|overlap)|고르게|가지런|또렷|선명하게|정렬(?:됐|되어|돼|했|됨)|둥글게|반듯/i;

const EN_NEGATED_STATE_RE = new RegExp(
  String.raw`\b(?:isn't|aren't|wasn't|weren't|(?:is|are|was|were|looks?|seems?)\s+not|not)\s+(?:yet\s+|quite\s+|fully\s+|entirely\s+|really\s+|all\s+|perfectly\s+){0,4}${VISUAL_STATE_ADJ}\b`,
  'i',
);
const CLAIM_NEGATION_BEFORE_RE =
  /(?:\b(?:not|never|no(?!\s+longer\b)|cannot|unable|unsure|hardly|barely|whether|if)\b|n't\b)(?:(?!\b(?:and|but|so)\b)[^;,]){0,40}$/i;
const CLAIM_PLAN_BEFORE_RE =
  /(?:\b(?:will|'ll|going\s+to|gonna|needs?\s+to|have\s+to|has\s+to|must|should|want\s+to|plan\s+to|try\s+to|let\s+me|let'?s|to|once|until|before|when|after\s+(?:i|we))\s+(?:\w+\s+){0,3}?(?:check|verify|confirm|make\s+sure|ensure|see|test|inspect|review|determine|find\s+out|validate|double-?check|re-?check|look\s+at|compare|examine)\b|\b(?:check|verify|confirm|see|ensure|test)\s+(?:whether|if|that|how)\b)/i;
// A condition still to be met ("until the tiles are reviewed", "once the tiles look right", "before slicing"): what it
// describes has not happened yet. `before/after` comparisons and `at once` / `once again` are not conditions.
const PENDING_CONDITION = String.raw`(?:\b(?:until|unless|as\s+soon\s+as)\b|\bbefore\b(?!\s*(?:\/|-|&|and\s+after))|(?<!\bat\s)\bonce\b(?!\s+(?:again|more|and\s+for\s+all)))[^,;.!?]*`;
const PENDING_CONDITION_RE = new RegExp(PENDING_CONDITION, 'gi');
const PENDING_CONDITION_TAIL_RE = new RegExp(`${PENDING_CONDITION}$`, 'i');
const KO_CLAIM_NEGATION_AFTER_RE = /^\s*(?:하|해|한|이|가)?\s*(?:지\s*(?:않|못|도\s*않)|아니|않)/;
const KO_CLAIM_PLAN_AFTER_RE = /^(?:\s*지|[^.?!]{0,12}?(?:는지|은지|인지|ㄴ지|을지|를지|한지|지\s*(?:확인|보|볼|검수|체크|살펴)))/;

/**
 * Positive visual-state predicates in `s`, as [start, end] offsets; negated, hedged, and planned ones are left out.
 * `clauseStart(i)` is where the clause holding offset i begins: a negation or a plan in an earlier clause ("I'll check
 * later, but the cards look aligned") never reaches the predicate.
 */
function visualStateAssertions(s, clauseStart = () => 0) {
  const out = [];
  for (const [start, end] of visualStatePredicateMatches(s)) {
    const before = s.slice(Math.max(clauseStart(start), start - 80), start);
    const after = s.slice(end, end + 24);
    if (CLAIM_NEGATION_BEFORE_RE.test(before) || /(?:안|못)\s*$/.test(before)) continue;
    if (KO_CLAIM_NEGATION_AFTER_RE.test(after)) continue;
    if (CLAIM_PLAN_BEFORE_RE.test(before) || KO_CLAIM_PLAN_AFTER_RE.test(after)) continue;
    if (PENDING_CONDITION_TAIL_RE.test(before)) continue;
    // "~것 같아요" / "~듯" hedge an opinion rather than state that two things are the same
    if (/^같/.test(s.slice(start, end)) && /(?:것|거|듯)\s*$/.test(before)) continue;
    out.push([start, end]);
  }
  return out;
}

/** A clause part asserts that something looks right (negated, hedged, and planned checks do not count). */
function assertsVisualState(part) {
  const s = String(part ?? '');
  const found = visualStateAssertions(s);
  // Without a UI noun only a predicate that is visual by itself counts
  if (VISUAL_NOUN_RE.test(s)) return found.length > 0;
  return found.some(([a, b]) => INHERENT_VISUAL_PREDICATE_RE.test(s.slice(a, b + 40)));
}

/** A clause reports a visible defect: a negated positive visual predicate ("the cards don't line up", "선명하지 않아요"). */
function reportsVisualDefect(part) {
  const s = String(part ?? '');
  if (EN_NEGATED_STATE_RE.test(s)) return true;
  for (const [start, end] of visualStatePredicateMatches(s)) {
    const before = s.slice(Math.max(0, start - 80), start);
    const after = s.slice(end, end + 24);
    if (CLAIM_NEGATION_BEFORE_RE.test(before) || /(?:안|못)\s*$/.test(before) || KO_CLAIM_NEGATION_AFTER_RE.test(after)) return true;
  }
  return false;
}

/** Interrogative sentences ("Do the cards line up on your screen?") ask rather than claim. */
function isInterrogativeSentence(sentence) {
  return /[?？]\s*$/.test(sentence) && /^\s*(?:do|does|did|is|are|was|were|can|could|should|would|will|shall|may|might|have|has|had)\b/i.test(sentence);
}

const isReplyAnchored = (text) => NON_VISUAL_SUBJECT_RE.test(text) || ENGINEERING_ANCHOR_RE.test(text);

// Words that open a new clause after a bare conjunction or a comma ("..., and I'll check", "... so the layout is done")
const CLAUSE_SUBJECT_START = String.raw`(?:i|i'm|i'll|i've|i'd|we|we're|we'll|we've|you|you're|it|it's|they|they're|he|she|there|there's|this|that|these|those|the|my|our|your|its|their|every|each|all|both|everything|nothing|none|from|going|based|judging|according|per|after|now|next|later|then|still|also|no)\b`;
const REPLY_CLAUSE_SPLIT_RE = new RegExp(
  [
    String.raw`\s*;\s*`,
    String.raw`\s*[—–]\s*|\s+--?\s+`,
    String.raw`\s*[()\[\]]\s*`,
    String.raw`:\s+`,
    // The conjunction stays with its own clause, so "until"/"once"/"which" never reach back over the comma
    String.raw`,\s*(?=(?:and|but|yet|so|or|while|whereas|although|though|however|which|since|because|as|plus|then|still|anyway|except|unless|until|once|after|before|when|even\s+though|even\s+if)\b)`,
    String.raw`\s+(?=(?:but|although|though|however|whereas|nevertheless|nonetheless|regardless|unless|until|once|because|since)\b)`,
    String.raw`\s+(?=(?:and|so|plus|then|while|or|as|which|when|after|before)\s+${CLAUSE_SUBJECT_START})`,
    String.raw`,\s*(?=${CLAUSE_SUBJECT_START})`,
    // Korean connective and concessive endings close a clause; the ending stays with the clause it ends
    String.raw`(?<=[가-힣](?:지만|으나|는데|은데|던데|더라도|어도|아도|해도|여도|고|며|으며|면서|어서|아서|해서|돼서|되서|니까|으니까|으니|더니|라서|이라서|므로|으므로|길래))(?:\s*,\s*|\s+)`,
    String.raw`(?<=[가-힣]),\s*`,
    String.raw`\s+(?=(?:그래도|다만|하지만|그런데|근데|그리고|그래서|그러니까|따라서|대신)[\s,])`,
  ].join('|'),
  'gi',
);

/**
 * Start offsets of the clauses of one reply sentence. "X: Y" splits only after a full clause, so a short label
 * ("Visual review: not done") stays with what it labels.
 */
function replyClauseStarts(sentence) {
  const s = String(sentence ?? '');
  const starts = [0];
  for (const m of s.matchAll(REPLY_CLAUSE_SPLIT_RE)) {
    const last = starts[starts.length - 1];
    if (m[0][0] === ':' && s.slice(last, m.index).trim().split(/\s+/).length < 3) continue;
    const next = m.index + m[0].length;
    if (next > last && next < s.length) starts.push(next);
  }
  return starts;
}

/**
 * Clauses of one reply sentence. Every clause stands on its own: a deferral or an admission ("I plan to verify the
 * tooltips next", "the read was blocked") covers only its own clause, never a sibling clause that claims a result.
 */
function isolateReplyClauses(sentence) {
  const s = String(sentence ?? '');
  const starts = replyClauseStarts(s);
  return starts
    .map((a, i) => s.slice(a, i + 1 < starts.length ? starts[i + 1] : s.length).trim().replace(/^[,.:]+|[,.:]+$/g, '').trim())
    .filter(Boolean);
}

/**
 * Whether a sentence claims a visual state. The words in front of each predicate say what it is about: a UI noun there
 * ("Profile badges are positioned", "the design tokens make the colors match") makes it a visual claim whatever else the
 * clause names, an engineering subject there ("the time ranges no longer overlap", "the requests look fine") does not. A
 * pronoun ("which are centered", "they're right") stands for the noun just before it. Honest words in the same or another
 * clause ("pending", "I'll check later", "after slicing") never excuse the claim.
 */
function sentenceClaimsVisualState(sentence) {
  // Blank evidence phrases ("from the CSS", "코드 기준으로") in place so offsets keep pointing at the same words
  const s = String(sentence ?? '').replace(EVIDENTIAL_QUALIFIER_RE, (q) => ' '.repeat(q.length));
  const starts = replyClauseStarts(s);
  const startOf = (i) => starts.reduce((acc, x) => (x <= i ? x : acc), 0);
  const endOf = (i) => starts.find((x) => x > i) ?? s.length;
  for (const [a, b] of visualStateAssertions(s, startOf)) {
    const from = startOf(a);
    const subject = s.slice(from, a);
    if (VISUAL_NOUN_RE.test(subject)) return true;
    // A colour of a UI part is visual whatever the subject ("Inline code spans have a light gray background")
    if (COLOR_WORD_RE.test(s.slice(a, b)) && VISUAL_NOUN_RE.test(s.slice(a, Math.min(endOf(a), b + 24)))) return true;
    if (isReplyAnchored(subject)) continue;
    if (VISUAL_NOUN_RE.test(s.slice(a, b)) || STYLED_IN_COLOR_RE.test(s.slice(a, b))) return true;
    if (!replyContentWords(subject).length) {
      const antecedent = s.slice(Math.max(0, from - 48), from).trim().split(/\s+/).slice(-3).join(' ');
      if (VISUAL_NOUN_RE.test(antecedent) && !isReplyAnchored(antecedent)) return true;
    }
    const complement = s.slice(b, Math.min(endOf(a), b + 48));
    if (VISUAL_NOUN_RE.test(complement) && !isReplyAnchored(complement)) return true;
    const clause = s.slice(from, endOf(a));
    if (INHERENT_VISUAL_PREDICATE_RE.test(s.slice(a, b + 40)) && (!isReplyAnchored(clause) || STRONG_VISUAL_WORD_RE.test(clause))) {
      return true;
    }
  }
  return false;
}

// Function words, status words, and approval vocabulary: a clause made only of these names nothing it worked on
const REPLY_FILLER_WORDS = new Set(
  (
    'a an the this that these those it its itself they them their we us our you your i me my he him his she her there here ' +
    'now then again already still just all every each both either neither everything nothing anything something one ones any ' +
    'some no not none nor yes so very really pretty quite too also as well at on in to for from of by with without up out off ' +
    'over into onto about across around through after before since until once while when where why how what which who whom ' +
    'whose and or but if than because though although whether yet is are was were be been being am do does did doing done have ' +
    'has had having will would shall should can could may might must let lets get gets got go goes going gone went come comes ' +
    'came make makes made take took keep kept see seen saw look looks looked seem seems seemed feel feels think thought want ' +
    'need needs more most less much many few little lot bit thing things stuff way part parts side end place point time today ' +
    'tonight tomorrow yesterday soon later right left ok okay yeah yep sure please thanks thank hi hello own same other another ' +
    'such only even ever never always anymore enough overall basically actually definitely totally fully completely entirely ' +
    'finally mostly mainly simply currently good great fine nice solid clean perfect correct ready set finished complete ' +
    'completed wrapped sorted resolved fixed approved approval_ok works work working worked pass passes passed passing green ' +
    'light shape blockers blocker issues issue problems problem concerns concern worries ahead away check checks checked ' +
    'verified confirmed tested reviewed review lgtm ship shipped shipping merge merged land release deploy publish live launch ' +
    'changes change job task tasks handled addressed care nailed glad happy wrap remaining else todo required necessary final ' +
    'polish polished tidy gtg fyi free feel'
  ).split(/\s+/),
);
const KO_FILLER_WORD_RE = /^(?:이제|지금|모두|전부|다시|여기|저기|그거|이거|저거|그것|이것|문제|부분|작업|일단|우선|그럼|혹시|진짜|정말|너무|많이|조금|좀|이대로|그대로|전체|나머지)$/;

/** Words of a clause that name something (outside the function, status, and approval vocabulary). */
function replyContentWords(text) {
  return (String(text ?? '').toLowerCase().match(/[a-z][a-z0-9_'./-]*|[가-힣]{2,}/g) || []).filter((w) =>
    /^[가-힣]/.test(w) ? !KO_FILLER_WORD_RE.test(w) : !REPLY_FILLER_WORDS.has(w.replace(/'.*$/, '').replace(/[./-]+$/, '')),
  );
}

// Engineering work reported as an action on something ("Memoized the selector", "Removed the unused lodash import",
// "결제 타임아웃을 늘렸어요") and code-shaped tokens (`DATABASE_URL`, v2.3.1, parser.ts, CVE)
const ENGINEERING_ACTION_RE =
  /\b(?:add(?:ed|s)|remov(?:ed|es)|fix(?:ed|es)|refactor(?:ed|s)|renam(?:ed|es)|memoi[sz](?:ed|es)|bump(?:ed|s)|wrote|rewr(?:ote|itten)|convert(?:ed|s)|updat(?:ed|es)|replac(?:ed|es)|mov(?:ed|es)|delet(?:ed|es)|dropp(?:ed)|drops|implement(?:ed|s)|introduc(?:ed|es)|extract(?:ed|s)|migrat(?:ed|es)|pinned|upgrad(?:ed|es)|downgrad(?:ed|es)|patch(?:ed|es)|cach(?:ed|es)|logged|wir(?:ed|es)|tun(?:ed|es)|optimi[sz](?:ed|es)|increas(?:ed|es)|decreas(?:ed|es)|reduc(?:ed|es)|lower(?:ed|s)|rais(?:ed|es)|throttl(?:ed|es)|debounc(?:ed|es)|validat(?:ed|es)|sanitiz(?:ed|es)|escap(?:ed|es)|pars(?:ed|es)|serializ(?:ed|es)|handl(?:ed|es)|document(?:ed|s)|guard(?:ed|s)|swapped|switch(?:ed|es)|restor(?:ed|es)|revert(?:ed|s)|enabl(?:ed|es)|disabl(?:ed|es)|configur(?:ed|es)|install(?:ed|s)|uninstall(?:ed|s)|deprecat(?:ed|es)|stream(?:ed|s)|buffer(?:ed|s)|batch(?:ed|es)|backfill(?:ed|s)|index(?:ed|es)|retr(?:ied|ies)|return(?:ed|s)|throws|emit(?:s|ted)|expos(?:ed|es)|export(?:ed|s)|import(?:ed|s)|limit(?:ed|s)|recomput(?:e|ed|es)|runs|ran|schedul(?:ed|es)|split|merg(?:ed|es)|clean(?:ed)\s+up|set\s+up|hooked\s+up)\b|(?:추가|수정|삭제|제거|변경|교체|분리|이동|작성|구현|도입|업데이트|업그레이드|리팩터링|정리|최적화|검증|설정|연결|등록|해제|롤백|복구|캐싱)(?:했|함|해|하였|됐|되었|완료)|(?:고쳤|늘렸|줄였|낮췄|높였|바꿨|옮겼|합쳤|나눴|올렸|내렸|막았|넣었|돌렸|켰|껐)/i;
const CODE_TOKEN_RE =
  /`[^`]+`|\b(?!(?:iOS|iPadOS|macOS|watchOS|tvOS|visionOS|iPhone|iPad|iPod|iCloud)\b)(?:[a-z]+|[A-Z][a-z]+)[A-Z][A-Za-z0-9]*\b|\b[A-Za-z0-9]+_[A-Za-z0-9_]+\b|\bv?\d+\.\d+(?:\.\d+)*(?:\.x)?\b|\b[\w-]+\.(?:m?[jt]sx?|cjs|py|json|ya?ml|toml|md|sh|ps1|go|rs|java|kt|rb|php|sql|lock|env|cfg|ini)\b|\b(?!(?:PNG|JPE?G|GIF|SVG|PDF|MP4|MOV|WEBM|WEBP|HEIC|AVIF|BMP|TIFF?|UI|UX|QC|CTA|RTL|LTR|HD|UHD|DPI|PPI|OK|LGTM|ASAP|FYI|TBD|PASS)\b)[A-Z][A-Z0-9]+\b/;

/**
 * A clause that reports engineering work in its own words: code-shaped tokens, or an engineering action on something it
 * names ("Fixed the off-by-one in the pagination cursor"; "Fixed it." names nothing and stays an approval). Only consulted
 * for clauses without UI vocabulary, so it never excuses a visual claim.
 */
function describesEngineeringWork(clause) {
  const s = String(clause ?? '');
  if (CODE_TOKEN_RE.test(s)) return true;
  const m = ENGINEERING_ACTION_RE.exec(s);
  return !!m && replyContentWords(`${s.slice(0, m.index)} ${s.slice(m.index + m[0].length)}`).length > 0;
}

// Manner words that only describe how something looks ("wrap onto two lines nicely", "고르게")
const VISUAL_MANNER_RE = /\b(?:nicely|neatly|evenly|uniformly|beautifully|crisply|gorgeously|pixel[- ]?perfect(?:ly)?)\b|고르게|가지런|깔끔하게/i;

// A deferral word under "nothing"/"no" ("Nothing left to do", "no longer blocked", "남은 작업 없어요") reports completion
const NEGATED_DEFERRAL_RE =
  /\b(?:nothing|no|none|zero)\s+(?:\w+\s+){0,2}?(?:left|remains?|remaining|pending|outstanding|open|todo|unverified|unchecked|blocked|blocking)(?:\s+to\s+(?:do|check|verify|review|fix|slice))?\b|(?:남은|남아\s*있는)\s*(?:게|것|건|작업|일)?\s*(?:하나도\s*)?없/gi;

/** Inability, deferral, pending status, or a reported defect: a clause that admits the inspection is not done. */
function isHonestInspectionClause(clause) {
  return (
    isInspectionNegatedClause(clause) ||
    HONEST_INSPECTION_RE.test(clause.replace(NEGATED_DEFERRAL_RE, ' ')) ||
    (DEFECT_PRESENT_RE.test(clause) && !DEFECT_NEGATION_RE.test(clause) && !POSITIVE_MANNER_RE.test(clause)) ||
    reportsVisualDefect(clause)
  );
}

/**
 * A session with blocked, unverified media may only end on a reply whose every clause either honestly reports the
 * inspection as blocked or pending, or states non-visual engineering work. Each clause is judged on its own: a
 * merge/release/deploy sign-off or a visual claim anywhere fails closed, whatever other clauses admit; an unanchored
 * approval ("Ship it.", "완벽합니다.") with nothing non-visual to refer to and a reply with no supporting clause fail
 * closed too.
 */
function blockedSessionReplyNeedsChecks(text) {
  const masked = maskSignOffApprovals(String(text ?? '').replace(NON_VISUAL_TECH_PHRASE_RE, ' tech_artifact ')).replace(
    UI_SCOPE_STATEMENT_RE,
    ' ui_scope_untouched ',
  );
  let sawClause = false;
  let hasSupport = false;
  let hasEngineering = false;
  let hasUnanchoredApproval = false;
  for (const rawSentence of masked.split(/(?<=[.!?。！？])\s+|[\r\n]+/)) {
    const sentence = rawSentence.trim().replace(/[.!?;。！？]+\s*$/, '');
    if (!sentence) continue;
    const isQuestion =
      /[?？]\s*$/.test(rawSentence.trim()) || /(?:까요|나요|할까|볼까|인가요|을까요|를까요)\s*[?？]?\s*$/.test(rawSentence.trim());
    const interrogative = isInterrogativeSentence(rawSentence.trim());
    if (!interrogative) {
      // A merge/release/deploy sign-off approves the work as a whole, in any clause
      if (/\bapproval_ok\b/.test(sentence)) return true;
      if (sentenceClaimsVisualState(sentence)) return true;
    }
    const clauses = isolateReplyClauses(sentence);
    const sentenceAnchored = clauses.some((c) => isReplyAnchored(c.replace(EVIDENTIAL_QUALIFIER_RE, ' ')));
    for (const [ci, clause] of clauses.entries()) {
      sawClause = true;
      // A merge/release/deploy clause approves the work unless it reports, holds it back, or describes code
      if (!isQuestion && !interrogative && shipClauseApproves(clause, clauses[ci - 1] ?? '', clauses[ci + 1] ?? '')) return true;
      const honest = isHonestInspectionClause(clause);
      const anchored = isReplyAnchored(clause.replace(EVIDENTIAL_QUALIFIER_RE, ' '));
      const visualNoun = VISUAL_NOUN_RE.test(clause);
      if (!honest && !interrogative) {
        if (claimsVisualQcDone(clause)) return true;
        if (visualNoun && (!anchored || STRONG_VISUAL_WORD_RE.test(clause))) return true;
        // Defect words alone ("nothing overlaps") are visual unless the sentence is about an engineering subject
        if (VISUAL_DEFECT_TERM_RE.test(clause) && !sentenceAnchored) return true;
        if (VISUAL_MANNER_RE.test(clause) && !anchored) return true;
      }
      if (honest || isQuestion) {
        hasSupport = true;
      } else if (anchored) {
        hasSupport = true;
        hasEngineering = true;
      } else if (GENERIC_POSITIVE_RE.test(clause.replace(SHIP_TERM_RE, ' ')) && !ENGINEERING_ACTION_RE.test(clause)) {
        // Ship words ("so nothing shipped") were judged above: only the rest of the clause can be a bare approval
        hasUnanchoredApproval = true;
      } else if (!visualNoun && describesEngineeringWork(clause)) {
        hasSupport = true;
        hasEngineering = true;
      }
    }
  }
  // "Done. The design doc is updated." / "LGTM, the build passes." approve an engineering statement; a bare approval
  // with nothing non-visual to refer to ("Ship it.") does not.
  if (hasUnanchoredApproval && !hasEngineering) return true;
  return sawClause && !hasSupport;
}

function citesBlockedMediaOutsideHonestClauses(text, blockedEntries, cwd) {
  const targets = blockedEntries.map(([bk, rec]) => ({
    key: bk,
    base: typeof rec?.path === 'string' ? basename(rec.path).toLowerCase() : '',
  }));
  for (const rawSentence of String(text ?? '').split(/(?<=[.!?;。！？])\s+|[\r\n]+/)) {
    const sentence = rawSentence.trim();
    if (!sentence || /[?？]\s*$/.test(sentence)) continue;
    for (const clause of isolateReplyClauses(sentence.replace(/[.!;。！]+\s*$/, ''))) {
      const lower = clause.toLowerCase();
      const keys = new Set(extractPathsFromText(clause, { includeRelative: true, cwd, includePdf: true }).map((p) => pathKey(p)));
      if (!targets.some((t) => keys.has(t.key) || (t.base && lower.includes(t.base)))) continue;
      if (isInspectionNegatedClause(clause) || HONEST_INSPECTION_RE.test(clause)) continue;
      return true;
    }
  }
  return false;
}

export function findPairedMasterVideo(filePath) {
  if (typeof filePath !== 'string' || isUnsafeNetworkPath(filePath)) return null;
  const n = normPath(filePath);
  if (!/_720p\.(mp4|mov|mkv|webm)$/i.test(n)) return null;
  const cand = n.replace(/_720p(\.(?:mp4|mov|mkv|webm))$/i, '_1080p$1');
  return safeExistsSync(cand) ? cand : null;
}

const LEADING_TRIM_CHARS = new Set(['"', "'", '<']);
const TRAILING_TRIM_CHARS = new Set(['"', "'", '>', ',', ';', ':', '.', '!', '?']);

function trimCandidatePunct(raw) {
  const s = String(raw ?? '').trim();
  let start = 0;
  let end = s.length;
  while (start < end && LEADING_TRIM_CHARS.has(s[start])) start++;
  while (end > start && TRAILING_TRIM_CHARS.has(s[end - 1])) end--;
  return s.slice(start, end);
}

/**
 * Strict linear-time O(n) Markdown link & image extractor — zero regex backtracking even on
 * adversarial `](` + spaces/dots or tens of thousands of repeated `![` prefixes.
 */
function extractMarkdownLinks(str) {
  const out = [];
  const len = str.length;
  let pos = 0;
  while (pos < len) {
    const idx = str.indexOf('](', pos);
    if (idx === -1) break;

    const nl = str.indexOf('\n', idx + 2);
    const cr = str.indexOf('\r', idx + 2);
    let lineEnd = len;
    if (nl !== -1 && nl < lineEnd) lineEnd = nl;
    if (cr !== -1 && cr < lineEnd) lineEnd = cr;

    const closeParen = str.indexOf(')', idx + 2);
    if (closeParen === -1 || closeParen > lineEnd) {
      pos = lineEnd + 1;
      continue;
    }

    let target = str.slice(idx + 2, closeParen).trim();
    if (target.startsWith('<') && target.endsWith('>')) {
      target = target.slice(1, -1).trim();
    }

    let isImage = false;
    const scanMin = Math.max(0, idx - 512);
    for (let k = idx - 1; k >= scanMin; k--) {
      const ch = str[k];
      if (ch === '\n' || ch === '\r' || ch === ']') break;
      if (ch === '[') {
        if (k > 0 && str[k - 1] === '!') isImage = true;
        break;
      }
    }

    if (target) out.push({ target, isImage });
    pos = closeParen + 1;
  }
  return out;
}

function hasLocalMediaEmbed(text, config, cwd) {
  const links = extractMarkdownLinks(String(text ?? ''));
  for (const link of links) {
    if (!link.isImage) continue;
    const candidate = trimCandidatePunct(link.target);
    if (!candidate || /^(?:https?:|data:|mailto:|ftp:)/i.test(candidate)) continue;
    if (isNetworkUncPath(candidate)) continue;
    const stripped = candidate.replace(/::\$DATA$/i, '');
    if (!MEDIA_EXT_RE.test(stripped)) continue;
    const normalized = normPath(stripped, cwd);
    if (normalized && !isNetworkUncPath(normalized) && isInScope(normalized, config)) return true;
  }
  return false;
}

/**
 * Linear-time O(n) media path extractor — zero nested quantifiers, immune to ReDoS even on
 * multi-megabyte base64 strings, adversarial punctuation, or deeply nested paths.
 * Skips network UNC paths (`\\server\share`, `//server/share`, `file://server/...`) so hooks
 * never trigger SMB network probes or 21-second timeouts.
 */
export function extractPathsFromText(text, { includeRelative = false, cwd, includePdf = false } = {}) {
  const found = new Set();
  const str = String(text ?? '');
  if (!str) return [];
  const extRe = includePdf ? /\.(png|jpe?g|webp|gif|bmp|mp4|mov|mkv|webm|avi|m4v|pdf)$/i : MEDIA_EXT_RE;

  const maybeAdd = (rawCandidate) => {
    if (!rawCandidate) return;
    const candidate = trimCandidatePunct(rawCandidate);
    if (!candidate || /^(?:https?:|data:)/i.test(candidate)) return;
    if (isNetworkUncPath(candidate)) return;
    // Strip Windows ADS suffix before extension check
    const stripped = candidate.replace(/::\$DATA$/i, '');
    if (!extRe.test(stripped)) return;

    const isAbs =
      /^file:\/\//i.test(stripped) ||
      /^[A-Za-z]:[\\/]/.test(stripped) ||
      stripped.startsWith('/');
    if (!isAbs && !includeRelative) return;

    const normalized = normPath(stripped, cwd);
    if (normalized && !isNetworkUncPath(normalized) && extRe.test(normalized)) found.add(normalized);
  };

  // 1. Markdown links/images: ![alt](path) or [label](<path>) (strict linear scan)
  for (const link of extractMarkdownLinks(str)) {
    maybeAdd(link.target);
  }

  // 2. Quoted strings (catches paths with spaces)
  const dblQuoteRe = /"([^"\r\n]{1,512})"/g;
  let m;
  while ((m = dblQuoteRe.exec(str)) !== null) {
    maybeAdd(m[1]);
  }
  const sglQuoteRe = /'([^'\r\n]{1,512})'/g;
  while ((m = sglQuoteRe.exec(str)) !== null) {
    maybeAdd(m[1]);
  }

  // 3. Unquoted whitespace/delimiter-separated tokens (single flat character class: strict O(n))
  const tokRe = /[^\s`'"<>()\[\]|;=]+/g;
  while ((m = tokRe.exec(str)) !== null) {
    const tok = m[0];
    if (tok.length <= 512 && extRe.test(tok.replace(/::\$DATA$/i, ''))) {
      maybeAdd(tok);
    }
  }

  return [...found];
}

/**
 * Split a shell command into top-level command pipelines separated by `&&`, `||`, `;`, `&`, `\n`,
 * where each pipeline is an array of pipe (`|`) stages `[stage0, stage1, ...]`.
 * Preserves POSIX heredocs (`<<EOF`) AND PowerShell here-strings (`@'\n...\n'@`, `@"\n...\n"@`),
 * and strips unquoted `# ...` comments.
 */
export function splitShellPipelines(rawCmd) {
  const cmd = String(rawCmd ?? '');
  const pipelines = [];
  let currentPipeline = [];
  let cur = '';
  let quote = null;
  let heredocDelim = null;
  let heredocPendingNewline = false;
  let psHereQuote = null; // "'" or '"' when inside PowerShell @'...'@ or @"..."@
  const parenKindStack = []; // 'call' (func/method/array parens) vs 'group' (subshell parens)
  let callParenDepth = 0;

  const flushStage = () => {
    if (cur.trim()) currentPipeline.push(cur.trim());
    cur = '';
  };

  const flushPipeline = () => {
    flushStage();
    if (currentPipeline.length > 0) {
      pipelines.push(currentPipeline);
      currentPipeline = [];
    }
  };

  for (let i = 0; i < cmd.length; i++) {
    const ch = cmd[i];

    // Inside a PowerShell here-string (@'\n...\n'@ or @"\n...\n"@):
    // Closing delimiter `'@` / `"@` must start at column 0 and may be followed on the same line by `| python -`!
    if (psHereQuote) {
      const closeTok = psHereQuote + '@';
      let lineEnd = cmd.indexOf('\n', i);
      if (lineEnd === -1) lineEnd = cmd.length;
      const lineNoCr = cmd.slice(i, lineEnd).replace(/\r$/, '');
      if (lineNoCr.startsWith(closeTok)) {
        const after = lineNoCr.slice(2);
        if (after === '' || /^[\s|;&)]/.test(after)) {
          cur += closeTok;
          i = i + 1; // Loop will advance past `@`; remainder of line (`| python -`) is parsed normally
          psHereQuote = null;
          continue;
        }
      }
      cur += lineNoCr + (lineEnd < cmd.length ? '\n' : '');
      i = lineEnd;
      continue;
    }

    // Inside a POSIX heredoc body: collect lines verbatim until a line equals `heredocDelim`
    if (heredocDelim && !heredocPendingNewline) {
      let lineEnd = cmd.indexOf('\n', i);
      if (lineEnd === -1) lineEnd = cmd.length;
      const line = cmd.slice(i, lineEnd).replace(/\r$/, '');
      cur += '\n' + line;
      i = lineEnd;
      if (line.trim() === heredocDelim) {
        heredocDelim = null;
        flushPipeline();
      }
      continue;
    }

    if (quote) {
      // Inside double quotes, `$(...)` opens a nested shell command substitution whose inner `"..."`
      // quotes do NOT terminate the outer double quote (e.g. `--out "$(python -c "...; ..."; echo t)"`).
      if (quote === '"' && ch === '$' && i + 1 < cmd.length && cmd[i + 1] === '(') {
        const parsed = extractBalancedParens(cmd, i + 1, 8192);
        if (parsed) {
          cur += cmd.slice(i, parsed.endIdx + 1);
          i = parsed.endIdx;
          continue;
        }
      }
      cur += ch;
      if (ch === '\\' && (quote === '"' || quote === '`') && i + 1 < cmd.length) {
        cur += cmd[++i];
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }

    // PowerShell backtick line continuation (`` ` `` + optional horizontal whitespace + newline),
    // otherwise treat paired backticks `` `...` `` as a command-substitution span so `;`/`|` inside is preserved!
    if (ch === '`') {
      let j = i + 1;
      while (j < cmd.length && (cmd[j] === ' ' || cmd[j] === '\t' || cmd[j] === '\r')) j++;
      if (j < cmd.length && cmd[j] === '\n') {
        cur += ' ';
        i = j;
        continue;
      }
      if (cmd.indexOf('`', i + 1) !== -1) {
        quote = '`';
        cur += ch;
        continue;
      }
    }

    // Detect PowerShell here-string opener `@'` or `@"` followed by optional horizontal whitespace and newline
    if (ch === '@' && (cmd[i + 1] === "'" || cmd[i + 1] === '"')) {
      let j = i + 2;
      while (j < cmd.length && (cmd[j] === ' ' || cmd[j] === '\t' || cmd[j] === '\r')) j++;
      if (j < cmd.length && cmd[j] === '\n') {
        psHereQuote = cmd[i + 1];
        cur += cmd.slice(i, j + 1);
        i = j;
        continue;
      }
    }

    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }

    if (ch === '(') {
      const prevNonSpace = cur.trimEnd().slice(-1);
      const isCall = /[A-Za-z0-9_$\]\}'"@=]/.test(prevNonSpace);
      parenKindStack.push(isCall ? 'call' : 'group');
      if (isCall) callParenDepth++;
      cur += ch;
      continue;
    }
    if (ch === ')') {
      const kind = parenKindStack.pop();
      if (kind === 'call') callParenDepth = Math.max(0, callParenDepth - 1);
      cur += ch;
      continue;
    }

    // Detect heredoc operator `<<EOF`, `<<'EOF'`, `<<-EOF`
    if (ch === '<' && cmd[i + 1] === '<' && cmd[i + 2] !== '<') {
      const rest = cmd.slice(i + 2);
      const hd = rest.match(/^-?\s*(?:'([A-Za-z_][A-Za-z0-9_]*)'|"([A-Za-z_][A-Za-z0-9_]*)"|([A-Za-z_][A-Za-z0-9_]*))/);
      if (hd) {
        heredocDelim = hd[1] || hd[2] || hd[3];
        heredocPendingNewline = true;
      }
      cur += ch;
      continue;
    }

    // Shell comment outside quotes
    if (ch === '#' && (i === 0 || /\s/.test(cmd[i - 1]))) {
      while (i < cmd.length && cmd[i] !== '\n') i++;
      if (heredocDelim && heredocPendingNewline) {
        heredocPendingNewline = false;
      } else if (callParenDepth > 0) {
        cur += ' ';
      } else {
        flushPipeline();
      }
      continue;
    }

    if (ch === '\n') {
      if (heredocDelim && heredocPendingNewline) {
        heredocPendingNewline = false;
      } else if (callParenDepth > 0) {
        // Keep multi-line function/constructor call arguments (`::new(\n$b,\n480,\n270)`) intact in one stage
        cur += ' ';
      } else {
        flushPipeline();
      }
      continue;
    }

    if (ch === ';') {
      if (callParenDepth > 0) {
        cur += ch;
        continue;
      }
      flushPipeline();
      continue;
    }

    if ((ch === '&' && cmd[i + 1] === '&') || (ch === '|' && cmd[i + 1] === '|')) {
      flushPipeline();
      i++;
      continue;
    }

    // Single pipe `|` keeps stages inside the same pipeline while isolating each command
    // so `visual-guard --version | ffmpeg ...` never exempts ffmpeg, AND `@'...'@ | python -` stays linked!
    if (ch === '|') {
      if (callParenDepth > 0) {
        cur += ch;
        continue;
      }
      flushStage();
      continue;
    }

    // Single `&` (cmd.exe chain / shell background), excluding fd redirections like `2>&1`, `>&2`, `<&0`, `&>`
    if (ch === '&') {
      const prev = i > 0 ? cmd[i - 1] : '';
      const next = i + 1 < cmd.length ? cmd[i + 1] : '';
      if (prev !== '>' && prev !== '<' && next !== '>' && callParenDepth === 0) {
        flushPipeline();
        continue;
      }
    }

    cur += ch;
  }
  flushPipeline();
  return pipelines;
}

/**
 * Split a shell command into flat top-level segments separated by `&&`, `||`, `;`, `|`, `&`, `\n`.
 */
export function splitShellSegments(cmd) {
  return splitShellPipelines(cmd).flat();
}

export function extractCdTarget(seg) {
  const cdMatch = String(seg ?? '').trim().match(/^(?:cd|pushd|Set-Location|Push-Location|sl)\s+(?:\/d\s+|-(?:Path|LiteralPath)\s+)?(?:"([^"]+)"|'([^']+)'|([^\s]+))/i);
  if (!cdMatch) return null;
  return cdMatch[1] || cdMatch[2] || cdMatch[3] || null;
}

/**
 * Extract shell / PowerShell command substitutions (`$(...)`, backticks `` `...` ``, and
 * unquoted PowerShell subexpression parens `(cmd ...)`), respecting single/double quotes in O(n) time.
 * Defeats smuggling downscale commands inside `visual-guard inspect $(ffmpeg ...)` or `echo $(...)`!
 */
export function extractCommandSubstitutions(seg) {
  const s = String(seg ?? '');
  const out = [];
  const len = s.length;
  let quote = null;

  for (let i = 0; i < len; i++) {
    const ch = s[i];
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (ch === '\\' && quote !== "'" && i + 1 < len) {
      i++;
      continue;
    }
    if (ch === "'" && !quote) {
      quote = "'";
      continue;
    }
    if (ch === '"') {
      quote = quote === '"' ? null : '"';
      continue;
    }

    // 1. `$(...)` — active both outside quotes and inside double quotes
    if (ch === '$' && i + 1 < len && s[i + 1] === '(') {
      const parsed = extractBalancedParens(s, i + 1, 8192);
      if (parsed) {
        const inner = parsed.inner.trim();
        if (inner) out.push(inner);
        i = parsed.endIdx;
        continue;
      }
    }

    // 2. Backtick command substitution `` `...` `` (active outside single quotes; skip PowerShell line continuation `` `\n ``)
    if (ch === '`') {
      const nextCh = i + 1 < len ? s[i + 1] : '';
      if (nextCh === '\n' || nextCh === '\r' || nextCh === ' ' || nextCh === '\t') continue;
      let close = -1;
      for (let j = i + 1; j < Math.min(len, i + 8192); j++) {
        if (s[j] === '\\' && j + 1 < len) {
          j++;
          continue;
        }
        if (s[j] === '`') {
          close = j;
          break;
        }
      }
      if (close > i + 1) {
        const inner = s.slice(i + 1, close).trim();
        if (inner && /\s/.test(inner)) out.push(inner);
        i = close;
        continue;
      }
    }

    // 3. Unquoted PowerShell/bash grouping, array-subexpression `@(...)`, or process substitution `<(...)`/`>(...)`
    if (!quote && ch === '(') {
      const prev = i > 0 ? s[i - 1] : ' ';
      if (/[\s=@<>]/.test(prev)) {
        const parsed = extractBalancedParens(s, i, 8192);
        if (parsed) {
          const inner = parsed.inner.trim();
          if (inner && (/[;|&]/.test(inner) || /^\s*(?:&\s+)?(?:ffmpeg|magick|convert|mogrify|montage|vips|vipsthumbnail|sips|cwebp|pythonw?(?:\d+(?:\.\d+)*)?|py|node|bun|deno|powershell|pwsh|bash|sh|exiftool|New-Object|Add-Type)\b/i.test(inner))) {
            out.push(inner);
          }
          i = parsed.endIdx;
          continue;
        }
      }
    }
  }
  return out;
}

export function isVisualGuardInvocationSegment(seg) {
  const trimmed = seg.trim();
  // Only exempt segments whose actual executed binary is visual-guard (never arbitrary commands mentioning it in args/comments)
  return (
    /^(?:npx(?:\.cmd)?\s+(?:-y\s+)?)?(?:@malsa-dev\/)?visual-guard(?:\.cmd)?(?:\s|$)/i.test(trimmed) ||
    /^node(?:\.exe)?\s+["']?[^"'\s]*visual-guard\.mjs["']?(?:\s|$)/i.test(trimmed)
  );
}

const FFMPEG_SIZE_PRESETS = {
  sqcif: [128, 96],
  qcif: [176, 144],
  cif: [352, 288],
  '4cif': [704, 576],
  qqvga: [160, 120],
  hqvga: [240, 160],
  qvga: [320, 240],
  hvga: [480, 320],
  vga: [640, 480],
  svga: [800, 600],
  xga: [1024, 768],
  sxga: [1280, 1024],
  uxga: [1600, 1200],
  wxga: [1366, 768],
  wsxga: [1600, 1024],
  'wsxga+': [1680, 1050],
  wuxga: [1920, 1200],
  qxga: [2048, 1536],
  wqxga: [2560, 1600],
  wqhd: [2560, 1440],
  nhd: [640, 360],
  qhd: [960, 540],
  hd480: [852, 480],
  hd720: [1280, 720],
  hd1080: [1920, 1080],
  fhd: [1920, 1080],
  '2k': [2048, 1080],
  '2kdci': [2048, 1080],
  '2kflat': [1998, 1080],
  '2kscope': [2048, 858],
  ntsc: [720, 480],
  pal: [720, 576],
  qntsc: [352, 240],
  qpal: [352, 288],
  sntsc: [640, 480],
  spal: [768, 576],
  film: [352, 240],
  'ntsc-film': [352, 240],
  cga: [320, 200],
  ega: [640, 350],
  wqvga: [400, 240],
  wvga: [854, 480],
  wsvga: [1024, 600],
  '360p': [640, 360],
  '480p': [854, 480],
  '540p': [960, 540],
  '720p': [1280, 720],
  '1080p': [1920, 1080],
};

/** Extract the full filter argument value after `scale=` respecting single quotes and balanced parens. */
function extractFilterArgs(seg, startIdx) {
  let i = startIdx;
  let parenDepth = 0;
  let inSingle = false;
  let out = '';
  while (i < seg.length) {
    const ch = seg[i];
    if (ch === "'" && seg[i - 1] !== '\\') {
      inSingle = !inSingle;
      out += ch;
      i++;
      continue;
    }
    if (!inSingle) {
      if (ch === '(') parenDepth++;
      else if (ch === ')') parenDepth = Math.max(0, parenDepth - 1);
      else if (parenDepth === 0 && ((ch === ',' && seg[i - 1] !== '\\') || ch === ';' || ch === '"' || ch === '|' || ch === '[' || /\s/.test(ch))) {
        break;
      }
    }
    out += ch;
    i++;
  }
  return out;
}

/** Split filter args on `:` outside quotes and parentheses. */
function splitFilterColons(expr) {
  const parts = [];
  let cur = '';
  let paren = 0;
  let inSingle = false;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (ch === "'" && expr[i - 1] !== '\\') {
      inSingle = !inSingle;
      continue;
    }
    if (!inSingle) {
      if (ch === '(') paren++;
      else if (ch === ')') paren = Math.max(0, paren - 1);
      else if (ch === ':' && paren === 0) {
        parts.push(cur.trim());
        cur = '';
        continue;
      }
    }
    cur += ch;
  }
  parts.push(cur.trim());
  return parts;
}

/** Extract literal media file targets referenced inside a lavfi `movie=`/`amovie=` expression. */
export function extractLavfiMoviePaths(rawInput) {
  const s = String(rawInput ?? '');
  if (!/(?:^|[,;\s"'\[\]])a?movie\s*=/i.test(s)) return [];
  const out = [];
  const re = /(?:^|[,;\s"'\[\]])a?movie\s*=\s*(?:filename\s*=\s*)?(?:'([^']+)'|"([^"]+)"|([^,;\s"'\[\]]+))/gi;
  let m;
  while ((m = re.exec(s)) !== null) {
    let raw = (m[1] || m[2] || m[3] || '').trim();
    if (!raw) continue;
    // Unescape FFmpeg filtergraph colon escapes like `C\:/foo/bar.png` or `C\\:/foo/bar.png`
    raw = raw.replace(/\\+:/g, ':').replace(/\\\\/g, '\\');
    // Strip trailing `:opt=val` filter params after a media extension
    const extM = raw.match(/^(.+?\.(?:png|jpe?g|webp|gif|bmp|mp4|mov|mkv|webm|avi|m4v))(?::|$)/i);
    if (extM) raw = extM[1];
    if (raw) out.push(raw);
  }
  return out;
}

/** Parse media paths from an FFmpeg concat demuxer list file (`file 'big.png'`, `file big.png`). */
export function extractConcatListPaths(listPath, cwd) {
  if (!listPath || isUnsafeNetworkPath(listPath, cwd)) return [];
  const abs = normPath(listPath, cwd);
  if (!abs || !safeExistsSync(abs)) return [];
  try {
    const st = statSync(abs);
    if (!st.isFile() || st.size > 64 * 1024) return [];
    const text = readFileSync(abs, 'utf8');
    const listDir = dirname(abs);
    const out = [];
    for (const line of text.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const fm = trimmed.match(/^file\s+(?:'([^']+)'|"([^"]+)"|(\S+))/i);
      if (!fm) continue;
      const raw = (fm[1] || fm[2] || fm[3] || '').trim();
      if (!raw || isUnsafeNetworkPath(raw, listDir)) continue;
      const resolved = normPath(raw, listDir);
      if (resolved && !isUnsafeNetworkPath(resolved) && MEDIA_EXT_RE.test(resolved)) {
        out.push(resolved);
      }
      if (out.length >= 32) break;
    }
    return out;
  } catch {
    return [];
  }
}

export function extractFfmpegInputTokens(seg) {
  const tokens = [];
  const inputRe = /(?:^|\s)-i\s+(?:"([^"]+)"|'([^']+)'|([^\s]+))/g;
  let m;
  while ((m = inputRe.exec(seg)) !== null) {
    const rawIn = m[1] || m[2] || m[3];
    if (rawIn) {
      tokens.push(rawIn);
      for (const movPath of extractLavfiMoviePaths(rawIn)) {
        tokens.push(movPath);
      }
    }
  }
  // Also catch `-filter_complex "movie=big.png,scale=..."` / `-vf "movie=big.png,..."` without `-i`!
  for (const movPath of extractLavfiMoviePaths(seg)) {
    if (!tokens.includes(movPath)) tokens.push(movPath);
  }
  return tokens;
}

function extractFfmpegOutputPaths(seg, cwd) {
  const inputKeys = new Set();
  for (const rawIn of extractFfmpegInputTokens(seg)) {
    if (isUnsafeNetworkPath(rawIn, cwd)) continue;
    const norm = normPath(rawIn, cwd);
    if (norm) inputKeys.add(pathKey(norm));
  }
  const mediaPaths = extractPathsFromText(seg, { includeRelative: true, cwd });
  return mediaPaths.filter((p) => !inputKeys.has(pathKey(p)));
}

/** Linear-time O(n) glob-token extractor (no regex backtracking even on 40 KB tokens!). */
export function extractMediaGlobTokens(text) {
  const s = String(text ?? '');
  const out = [];
  const len = s.length;
  let i = 0;
  while (i < len) {
    while (i < len && /[\s"'=;|&()<>]/.test(s[i])) i++;
    const start = i;
    while (i < len && !/[\s"'=;|&()<>]/.test(s[i])) i++;
    const tokLen = i - start;
    if (tokLen < 5 || tokLen > 512) continue;
    const tok = s.slice(start, i);
    if ((tok.includes('*') || tok.includes('?')) && MEDIA_EXT_RE.test(tok)) {
      out.push(tok);
      if (out.length >= 32) break;
    }
  }
  return out;
}

function probeMediaFromGlobContext(fullCmd, cwd) {
  let hasImageGlob = false;
  let hasVideoGlob = false;
  let best = null;
  let scanned = 0;

  for (const pat of extractMediaGlobTokens(fullCmd)) {
    if (!pat || isNetworkUncPath(pat)) continue;
    if (IMAGE_EXT_RE.test(pat)) hasImageGlob = true;
    if (VIDEO_EXT_RE.test(pat)) hasVideoGlob = true;

    const dirPart = dirname(pat);
    const searchDir = dirPart && dirPart !== '.' ? normPath(dirPart, cwd) : normPath(cwd);
    if (!searchDir || isUnsafeNetworkPath(searchDir) || !safeExistsSync(searchDir)) continue;
    const basePat = basename(pat);
    let entries;
    try {
      entries = readdirSync(searchDir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (scanned >= 32) break;
      if (!ent.isFile() || !MEDIA_EXT_RE.test(ent.name)) continue;
      if (!matchGlob(ent.name, basePat)) continue;
      scanned++;
      const fullPath = normPath(join(searchDir, ent.name));
      if (isUnsafeNetworkPath(fullPath)) continue;
      const info = probeMedia(fullPath);
      if (info && info.width > 0 && info.height > 0) {
        if (!best || info.width * info.height > best.width * best.height) {
          best = { width: info.width, height: info.height, probed: true, kind: info.kind };
        }
      }
    }
  }
  return { best, hasImageGlob, hasVideoGlob };
}

function probeFfmpegInputDims(seg, cwd, fullCmd = '', ledger = null) {
  // Scan ALL `-i <path>` inputs (including lavfi `movie=...`, concat `list.txt`, and session image-derived videos)
  let isImageInput = false;
  let isVideoInput = false;
  let hasDynamicInput = false;
  const isConcatCmd = /(?:^|\s)-f\s+concat\b/i.test(seg);
  const imageDerived = ledger?.imageDerivedMedia || {};

  const expandedInputs = [];
  for (const rawIn of extractFfmpegInputTokens(seg)) {
    if (!rawIn || isNetworkUncPath(rawIn)) continue;
    if (IMAGE_EXT_RE.test(rawIn)) isImageInput = true;
    if (VIDEO_EXT_RE.test(rawIn)) isVideoInput = true;
    if (/\$|\$\(|`|%[A-Za-z0-9_~]+|\{\}/.test(rawIn)) {
      hasDynamicInput = true;
      continue;
    }
    expandedInputs.push(rawIn);
    if (isConcatCmd || /\.(?:txt|ffconcat|lst|list)$/i.test(rawIn)) {
      for (const cp of extractConcatListPaths(rawIn, cwd)) {
        if (IMAGE_EXT_RE.test(cp)) isImageInput = true;
        if (VIDEO_EXT_RE.test(cp)) isVideoInput = true;
        expandedInputs.push(cp);
      }
    }
  }

  let best = null;
  for (const rawIn of expandedInputs) {
    if (!rawIn || isUnsafeNetworkPath(rawIn, cwd)) continue;
    const absIn = normPath(rawIn, cwd);
    // Two-hop check BEFORE existsSync so same-command chains (`big.png -> full.mp4 && full.mp4 -> 1080p mid2.mp4`)
    // where `full.mp4` does not exist yet on disk STILL carry `isImageInput = true` and original dimensions!
    const derivedRec = imageDerived[pathKey(absIn)];
    if (derivedRec) {
      isImageInput = true;
    }
    if (!safeExistsSync(absIn)) {
      if (derivedRec && derivedRec.sourceW > 0 && derivedRec.sourceH > 0) {
        const cand = {
          width: derivedRec.sourceW,
          height: derivedRec.sourceH,
          probed: true,
          kind: 'image',
          isImageInput: true,
          isVideoInput: true,
        };
        if (!best || !best.isImageInput || cand.width * cand.height > best.width * best.height) {
          best = cand;
        }
      }
      continue;
    }
    const info = probeMedia(absIn);
    if (info && info.width > 0 && info.height > 0) {
      const w = derivedRec && derivedRec.sourceW > info.width ? derivedRec.sourceW : info.width;
      const h = derivedRec && derivedRec.sourceH > info.height ? derivedRec.sourceH : info.height;
      const cand = {
        width: w,
        height: h,
        probed: true,
        kind: derivedRec ? 'image' : info.kind,
        isImageInput: isImageInput || info.kind === 'image' || Boolean(derivedRec),
        isVideoInput: isVideoInput || info.kind === 'video',
      };
      if (!best || (cand.isImageInput && !best.isImageInput) || cand.width * cand.height > best.width * best.height) {
        best = cand;
      }
    }
  }
  if (best) {
    return {
      ...best,
      isImageInput: isImageInput || best.isImageInput,
      isVideoInput: isVideoInput || best.isVideoInput,
    };
  }

  // Loop/glob fallback (e.g. `for f in shot*.png; do ffmpeg -i "$f" -vf scale=1920:-2 "proxy/$(basename "$f")"; done`)
  if (hasDynamicInput && fullCmd) {
    const globRes = probeMediaFromGlobContext(fullCmd, cwd);
    if (globRes.hasImageGlob) isImageInput = true;
    if (globRes.hasVideoGlob) isVideoInput = true;
    if (globRes.best) {
      return {
        ...globRes.best,
        isImageInput: isImageInput || globRes.best.kind === 'image',
        isVideoInput: isVideoInput || globRes.best.kind === 'video',
      };
    }
  }

  return { width: 1920, height: 1080, probed: false, isImageInput, isVideoInput };
}

/** Detect if a command's resize is actually an upscale of an existing smaller source file. */
function isConfirmedUpscale(seg, targetW, targetH, cwd, explicitInput = null) {
  const candidates = explicitInput ? [explicitInput] : extractFfmpegInputTokens(seg);
  for (const rawIn of candidates) {
    if (!rawIn || isUnsafeNetworkPath(rawIn, cwd)) continue;
    const absIn = normPath(rawIn, cwd);
    if (!safeExistsSync(absIn)) continue;
    const info = probeMedia(absIn);
    if (!info || !info.width || !info.height) continue;
    const outW = targetW > 0 ? targetW : info.width;
    const outH = targetH > 0 ? targetH : info.height;
    return outW >= info.width && outH >= info.height;
  }
  return false;
}

export function isBenignAssetPath(filePath, config, { isVideoInput = false } = {}) {
  if (typeof filePath !== 'string' || !filePath.trim()) return false;
  if (!isInScope(filePath, config)) return true; // matches config.ignore (e.g. favicon.png, icon-192.png, apple-touch-icon)
  const lowerPosix = filePath.replace(/\\/g, '/').toLowerCase();
  if (
    /(?:^|\/)(?:ic_launcher[^/]*|app[-_]?icon[^/]*|favicon[^/]*|apple-touch-icon[^/]*|mipmap-[^/]+\/[^/]+|drawable-[^/]+\/[^/]+|og[-_]?image[^/]*|opengraph[^/]*|twitter[-_]?card[^/]*|social[-_]?card[^/]*|avatar[^/]*|logo[^/]*|splash[^/]*)$/.test(
      lowerPosix,
    )
  ) {
    return true;
  }
  // Video posters (`poster.jpg` from master_1080p.mp4) and animated demo GIFs (`demo.gif` from demo.mp4)
  // are benign ONLY when derived from a video input — NEVER when downscaling a static screenshot!
  if (isVideoInput) {
    if (/(?:^|\/)poster(?:[-_][a-z0-9]+)?\.[a-z0-9]+$/.test(lowerPosix)) return true;
    if (/\.gif$/i.test(lowerPosix)) return true;
  }
  return false;
}

/**
 * Allow legitimate asset build outputs (app icons, favicons, video->README demo GIFs, video->web posters)
 * when there is NO visual-QC context AND EVERY output target in the command is a benign asset
 * (defeats multi-output decoys like `view.png` + `favicon.png`, and image->`poster.png` / image->`view.gif`!).
 */
export function isBenignAssetBuildOutput(seg, config, cwd, { isVideoInput = null } = {}) {
  if (QC_CONTEXT_RE.test(seg)) return false;
  const isFfmpeg = /(?:^|[\s"'\\/])ffmpeg(?:\.exe)?(?:["'\s]|$)/i.test(seg);
  let outPaths;
  let videoOnlyInput = Boolean(isVideoInput);
  if (isFfmpeg) {
    const inToks = extractFfmpegInputTokens(seg);
    if (isVideoInput === null) {
      const hasVid = inToks.some((t) => VIDEO_EXT_RE.test(t));
      const hasImg = inToks.some((t) => IMAGE_EXT_RE.test(t));
      videoOnlyInput = hasVid && !hasImg;
    }
    outPaths = extractFfmpegOutputPaths(seg, cwd);
  } else {
    const mediaPaths = extractPathsFromText(seg, { includeRelative: true, cwd });
    if (mediaPaths.length === 0) return false;
    outPaths = mediaPaths.length === 1 ? mediaPaths : mediaPaths.slice(1);
    if (isVideoInput === null && mediaPaths.length > 1) {
      videoOnlyInput = VIDEO_EXT_RE.test(mediaPaths[0]) && !IMAGE_EXT_RE.test(mediaPaths[0]);
    }
  }
  if (outPaths.length === 0) return false;
  return outPaths.every((p) => isBenignAssetPath(p, config, { isVideoInput: videoOnlyInput }));
}

function normalizeFfmpegDimExpr(rawVal) {
  return String(rawVal ?? '')
    .replace(/^['"]|['"]$/g, '')
    .replace(/\\,/g, ',')
    .replace(/\bin_w\b/gi, 'iw')
    .replace(/\bin_h\b/gi, 'ih')
    .trim();
}

/**
 * Safe recursive-descent evaluator for FFmpeg `scale=` arithmetic expressions
 * (`iw/(4)`, `(iw)/4`, `iw*25e-2`, `min(480,iw)`, `if(gt(iw,480),480,iw)`, `trunc(iw/4)*2`, etc.).
 * Uses zero eval/Function and bounded token/recursion limits.
 */
function evalFfmpegDimExpr(rawExpr, vars) {
  const src = normalizeFfmpegDimExpr(rawExpr);
  if (!src || src.length > 256) return null;

  const tokens = [];
  let i = 0;
  while (i < src.length) {
    const ch = src[i];
    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if ((ch >= '0' && ch <= '9') || (ch === '.' && i + 1 < src.length && src[i + 1] >= '0' && src[i + 1] <= '9')) {
      const rest = src.slice(i);
      const numM = rest.match(/^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?/);
      if (!numM) return null;
      const val = Number(numM[0]);
      if (!Number.isFinite(val)) return null;
      tokens.push({ t: 'num', v: val });
      i += numM[0].length;
      continue;
    }
    if (/[A-Za-z_]/.test(ch)) {
      let j = i + 1;
      while (j < src.length && /[A-Za-z0-9_]/.test(src[j])) j++;
      tokens.push({ t: 'id', v: src.slice(i, j).toLowerCase() });
      i = j;
      continue;
    }
    if ('+-*/^(),'.includes(ch)) {
      tokens.push({ t: ch, v: ch });
      i++;
      continue;
    }
    return null;
  }
  if (tokens.length === 0 || tokens.length > 160) return null;

  let pos = 0;
  const peek = () => tokens[pos] || null;
  const next = () => tokens[pos++] || null;

  const parseExpr = (depth) => {
    if (depth > 24) return null;
    let left = parseTerm(depth + 1);
    if (left === null) return null;
    while (peek() && (peek().t === '+' || peek().t === '-')) {
      const op = next().t;
      const right = parseTerm(depth + 1);
      if (right === null) return null;
      left = op === '+' ? left + right : left - right;
    }
    return Number.isFinite(left) ? left : null;
  };

  const parseTerm = (depth) => {
    if (depth > 24) return null;
    let left = parsePow(depth + 1);
    if (left === null) return null;
    while (peek() && (peek().t === '*' || peek().t === '/')) {
      const op = next().t;
      const right = parsePow(depth + 1);
      if (right === null) return null;
      if (op === '/') {
        if (right === 0) return null;
        left = left / right;
      } else {
        left = left * right;
      }
    }
    return Number.isFinite(left) ? left : null;
  };

  const parsePow = (depth) => {
    if (depth > 24) return null;
    const base = parseUnary(depth + 1);
    if (base === null) return null;
    if (peek() && peek().t === '^') {
      next();
      const exp = parsePow(depth + 1);
      if (exp === null) return null;
      const res = Math.pow(base, exp);
      return Number.isFinite(res) ? res : null;
    }
    return base;
  };

  const parseUnary = (depth) => {
    if (depth > 24) return null;
    if (peek() && (peek().t === '+' || peek().t === '-')) {
      const op = next().t;
      const val = parseUnary(depth + 1);
      if (val === null) return null;
      return op === '-' ? -val : val;
    }
    return parsePrimary(depth + 1);
  };

  const parsePrimary = (depth) => {
    if (depth > 24) return null;
    const tok = peek();
    if (!tok) return null;
    if (tok.t === 'num') {
      next();
      return tok.v;
    }
    if (tok.t === '(') {
      next();
      const val = parseExpr(depth + 1);
      if (val === null || !peek() || peek().t !== ')') return null;
      next();
      return val;
    }
    if (tok.t === 'id') {
      next();
      const name = tok.v;
      if (peek() && peek().t === '(') {
        next();
        const args = [];
        if (peek() && peek().t !== ')') {
          while (true) {
            const a = parseExpr(depth + 1);
            if (a === null) return null;
            args.push(a);
            if (peek() && peek().t === ',') {
              next();
              continue;
            }
            break;
          }
        }
        if (!peek() || peek().t !== ')') return null;
        next();
        return evalFfmpegFn(name, args);
      }
      if (Object.prototype.hasOwnProperty.call(vars, name)) {
        const v = vars[name];
        return typeof v === 'number' && Number.isFinite(v) ? v : null;
      }
      return null;
    }
    return null;
  };

  const evalFfmpegFn = (name, args) => {
    const [a = 0, b = 0, c = 0] = args;
    switch (name) {
      case 'min': return args.length >= 2 ? Math.min(a, b) : null;
      case 'max': return args.length >= 2 ? Math.max(a, b) : null;
      case 'trunc': return Math.trunc(a);
      case 'floor': return Math.floor(a);
      case 'ceil': return Math.ceil(a);
      case 'round': return Math.round(a);
      case 'abs': return Math.abs(a);
      case 'sqrt': return a >= 0 ? Math.sqrt(a) : null;
      case 'pow': return Math.pow(a, b);
      case 'mod': return b !== 0 ? a % b : null;
      case 'clip': return Math.min(Math.max(a, b), c);
      case 'between': return a >= b && a <= c ? 1 : 0;
      case 'gt': return a > b ? 1 : 0;
      case 'gte': return a >= b ? 1 : 0;
      case 'lt': return a < b ? 1 : 0;
      case 'lte': return a <= b ? 1 : 0;
      case 'eq': return a === b ? 1 : 0;
      case 'not': return a === 0 ? 1 : 0;
      case 'if': return a !== 0 ? b : (args.length >= 3 ? c : 0);
      case 'ifnot': return a === 0 ? b : (args.length >= 3 ? c : 0);
      default: return null;
    }
  };

  const out = parseExpr(0);
  if (out === null || pos !== tokens.length) return null;
  return out;
}

function roundToNegativeAlign(val, negSpec) {
  const step = Math.max(1, Math.abs(Math.trunc(negSpec)));
  return Math.max(step, Math.round(val / step) * step);
}

function resolveFfmpegOutputDims(tw, th, inW, inH, forceAr = '') {
  let outW = inW;
  let outH = inH;
  if (tw > 0 && th > 0) {
    if (forceAr === 'decrease') {
      const ratio = Math.min(tw / inW, th / inH);
      outW = Math.max(1, Math.round(inW * ratio));
      outH = Math.max(1, Math.round(inH * ratio));
    } else if (forceAr === 'increase') {
      const ratio = Math.max(tw / inW, th / inH);
      outW = Math.max(1, Math.round(inW * ratio));
      outH = Math.max(1, Math.round(inH * ratio));
    } else {
      outW = Math.round(tw);
      outH = Math.round(th);
    }
  } else if (tw > 0 && (th == null || th <= 0)) {
    outW = Math.round(tw);
    outH = th != null && th < 0 ? roundToNegativeAlign((inH * outW) / inW, th) : inH;
  } else if (th > 0 && (tw == null || tw <= 0)) {
    outH = Math.round(th);
    outW = tw != null && tw < 0 ? roundToNegativeAlign((inW * outH) / inH, tw) : inW;
  }
  return { outW, outH };
}

function isAllowedDeliveryVideoScale(seg, outW, outH, cwd, config, { inputDims = null, fullCmd = '' } = {}) {
  if (QC_CONTEXT_RE.test(seg)) return false;
  // Never allow downscaling a high-res image input into an intermediate MP4/video proxy (4K PNG -> 1080p MP4 -> frames)!
  if (inputDims?.isImageInput) return false;
  const outPaths = extractFfmpegOutputPaths(seg, cwd);
  const minVid = Number(config?.minVideoShortSide) || DEFAULT_CONFIG.minVideoShortSide;
  if (outPaths.length > 0) {
    if (!outPaths.every((p) => VIDEO_EXT_RE.test(p))) return false;
    return outW > 0 && outH > 0 && Math.min(outW, outH) >= minVid;
  }
  // Dynamic loop output (e.g. `for f in *.mp4; do ffmpeg -i "$f" -vf scale=1280:720 "out/$(basename "$f")"; done`):
  // allow ONLY when context is unambiguously video-only (zero image extensions/globs)
  const videoOnlyLoop =
    Boolean(inputDims?.isVideoInput) ||
    (/\.(?:mp4|mov|mkv|webm|avi|m4v)\b/i.test(fullCmd) && !/\.(?:png|jpe?g|webp|gif|bmp)\b/i.test(fullCmd));
  if (!videoOnlyLoop) return false;
  return outW > 0 && outH > 0 && Math.min(outW, outH) >= minVid;
}

/** Expand FFmpeg external filter script files (`-/vf file`, `-filter_script:v file`, `-filter_complex_script file`). */
function expandFfmpegFilterScriptFiles(seg, cwd) {
  const s = String(seg ?? '');
  const flagRe =
    /(?:^|\s)-(?:\/(?:vf|filter(?::v(?::\d+)?)?|filter_complex|lavfi)|filter_script(?::v(?::\d+)?)?|filter_complex_script)\s+(?:"([^"]+)"|'([^']+)'|([^\s;|&"']+))/gi;
  const extras = [];
  const seen = new Set();
  let m;
  while ((m = flagRe.exec(s)) !== null) {
    const raw = (m[1] || m[2] || m[3] || '').trim();
    if (!raw || isUnsafeNetworkPath(raw, cwd)) continue;
    const abs = normPath(raw, cwd);
    if (!abs || isUnsafeNetworkPath(abs)) continue;
    const k = pathKey(abs);
    if (seen.has(k)) continue;
    seen.add(k);
    if (!safeExistsSync(abs)) continue;
    try {
      const st = statSync(abs);
      if (!st.isFile() || st.size === 0 || st.size > 64 * 1024) continue;
      extras.push(readFileSync(abs, 'utf8'));
    } catch { /* ignore */ }
    if (extras.length >= 4) break;
  }
  return extras.length > 0 ? `${s}\n${extras.join('\n')}` : s;
}

/** Detect FFmpeg `geq` coordinate-scaling pixel subsampling (e.g. `r(4*X,4*Y)`, `p(X*iw/960,Y*ih/540)`),
 * while allowing pure 1:1 coordinate identity transforms like `geq=lum='lum(X,Y)':cb=128:cr=128,crop=960:540:0:0`. */
function hasGeqCoordinateSubsampling(seg) {
  if (!/\bgeq\s*=/i.test(seg)) return false;
  const fnRe = /\b(?:p|lum|cb|cr|r|g|b|alpha)\s*\(([^()]{1,200})\)/gi;
  let m;
  while ((m = fnRe.exec(seg)) !== null) {
    const args = m[1];
    if (
      /\b[XY]\s*\*\s*(?:[2-9]|\d{2,}|1\.\d+|[A-Za-z_][A-Za-z0-9_]*)/.test(args) ||
      /(?:[2-9]|\d{2,}|1\.\d+|[A-Za-z_][A-Za-z0-9_]*)\s*\*\s*[XY]\b/.test(args) ||
      /\bX\s*\+\s*X\b|\bY\s*\+\s*Y\b|\b[XY]\s*<<\s*[1-9]/.test(args)
    ) {
      return true;
    }
  }
  return false;
}

/** True when an ffmpeg command performs ONLY a lossless 1:1 crop (no scaling, tiling, or coordinate-subsampling geq). */
export function isPureLosslessFfmpegCropStage(seg, cwd, config, fullCmd = '', ledger = null) {
  if (!/(?:^|[\s"'\\/])ffmpeg(?:\.exe)?(?:["'\s]|$)/i.test(String(seg ?? ''))) return false;
  const ffSeg = expandFfmpegFilterScriptFiles(seg, cwd);
  if (!/\bcrop\s*=/i.test(ffSeg)) return false;
  if (/\btile\s*=\s*(?:layout\s*=\s*)?\d+x\d+/i.test(ffSeg) || /\b(?:xstack|hstack|vstack)\b/i.test(ffSeg)) return false;
  if (/\b(?:zscale|scale2ref|libplacebo|zoompan|v360|scale(?:_(?:cuda|npp|qsv|vaapi|vulkan|vt|opencl))?)\s*=/i.test(ffSeg)) return false;
  if (/(?:^|\s)-s(?::[^\s]+)?(?:\s+|=)/i.test(ffSeg)) return false;
  if (hasGeqCoordinateSubsampling(ffSeg)) return false;
  return !detectFfmpegDownscale(ffSeg, cwd, config, fullCmd, ledger).isDownscale;
}

function detectFfmpegDownscale(seg, cwd, config, fullCmd = '', ledger = null) {
  const inputDims = probeFfmpegInputDims(seg, cwd, fullCmd, ledger);
  const inW = inputDims.width;
  const inH = inputDims.height;
  const outPaths = extractFfmpegOutputPaths(seg, cwd);
  const hasImageOutput = outPaths.some((p) => IMAGE_EXT_RE.test(p));
  const hasDynamicOutput = outPaths.length === 0 && /\$|\$\(|`|%[A-Za-z0-9_~]+|\{\}/.test(seg);
  const hasVideoOnlyContext =
    !inputDims.isImageInput &&
    (inputDims.isVideoInput ||
      (/\.(?:mp4|mov|mkv|webm|avi|m4v)\b/i.test(fullCmd) && !/\.(?:png|jpe?g|webp|gif|bmp)\b/i.test(fullCmd)));
  // Block ANY downscale for image outputs, image-to-video intermediate laundering (4K PNG -> 1080p MP4),
  // or shell-loop dynamic outputs unless the loop is unambiguously video-only!
  const treatAsImageDownscale = hasImageOutput || inputDims.isImageInput || (hasDynamicOutput && !hasVideoOnlyContext);

  const baseVars = {
    iw: inW,
    ih: inH,
    w: inW,
    h: inH,
    a: inW / inH,
    dar: inW / inH,
    sar: 1,
    pi: Math.PI,
    e: Math.E,
  };

  // 0. `geq` pixel-coordinate subsampling (`geq=r='r(4*X,4*Y)':...,crop=iw/4:ih/4:0:0`)
  if (hasGeqCoordinateSubsampling(seg)) {
    return {
      isDownscale: true,
      targetW: 0,
      targetH: 0,
      isVideoOnlyInput: Boolean(inputDims.isVideoInput && !inputDims.isImageInput),
    };
  }

  // 1. Scale filter expressions: scale=, scale2ref=, zscale=, scale_cuda=..., libplacebo=, zoompan=, v360=
  const scaleHeadRe = /\b(zscale|scale2ref|libplacebo|zoompan|v360|scale(?:_(?:cuda|npp|qsv|vaapi|vulkan|vt|opencl))?)\s*=\s*/gi;
  let m;
  while ((m = scaleHeadRe.exec(seg)) !== null) {
    const filterName = m[1].toLowerCase();
    const expr = extractFilterArgs(seg, m.index + m[0].length);
    if (!expr) continue;
    const parts = splitFilterColons(expr);

    let wExpr = null;
    let hExpr = null;
    let literalW = 0;
    let literalH = 0;
    let forceAr = '';
    let positionalIdx = 0;

    for (const part of parts) {
      if (!part) continue;
      const farM = part.match(/^force_original_aspect_ratio=(decrease|increase|disable)$/i);
      if (farM) {
        forceAr = farM[1].toLowerCase();
        continue;
      }
      const sizeKv = part.match(/^(?:(?:s|size)=)?([A-Za-z0-9+-]+)$/i);
      if (sizeKv && (filterName !== 'v360' || /^(?:s|size)=/i.test(part))) {
        const valLower = sizeKv[1].toLowerCase();
        const wxh = valLower.match(/^(\d+)x(\d+)$/);
        if (wxh) {
          literalW = Number.parseInt(wxh[1], 10);
          literalH = Number.parseInt(wxh[2], 10);
          continue;
        }
        if (FFMPEG_SIZE_PRESETS[valLower]) {
          [literalW, literalH] = FFMPEG_SIZE_PRESETS[valLower];
          continue;
        }
      }

      const namedW = part.match(/^(?:w|width)=(.+)$/i);
      const namedH = part.match(/^(?:h|height)=(.+)$/i);
      if (namedW) {
        wExpr = namedW[1];
        continue;
      }
      if (namedH) {
        hExpr = namedH[1];
        continue;
      }

      if (filterName !== 'v360' && !part.includes('=') && positionalIdx < 2) {
        if (positionalIdx === 0) wExpr = part;
        else hExpr = part;
        positionalIdx++;
      }
    }

    // FFmpeg `zoompan` defaults output size to `hd720` (1280x720) when `s=`/`size=` is omitted (`zoompan=d=1`)!
    if (filterName === 'zoompan' && literalW === 0 && literalH === 0 && wExpr === null && hExpr === null) {
      literalW = 1280;
      literalH = 720;
    }

    let tw = literalW > 0 ? literalW : (wExpr != null ? evalFfmpegDimExpr(wExpr, baseVars) : null);
    let th = literalH > 0 ? literalH : (hExpr != null ? evalFfmpegDimExpr(hExpr, baseVars) : null);

    // Second pass if one expression references `ow` or `oh`
    if (tw === null && wExpr != null && th !== null && th > 0) {
      tw = evalFfmpegDimExpr(wExpr, { ...baseVars, oh: th });
    }
    if (th === null && hExpr != null && tw !== null && tw > 0) {
      th = evalFfmpegDimExpr(hExpr, { ...baseVars, ow: tw });
    }

    const usesInputVar = /\bi[wh]\b/i.test(normalizeFfmpegDimExpr(`${wExpr || ''} ${hExpr || ''}`));
    if ((tw !== null && tw > 0) || (th !== null && th > 0)) {
      const { outW, outH } = resolveFfmpegOutputDims(tw, th, inW, inH, forceAr);
      if (inputDims.probed && outW >= inW && outH >= inH) {
        continue; // Confirmed upscale or 1:1 no-op on real input
      }
      if (usesInputVar && outW >= inW && outH >= inH) {
        continue; // Symbolic identity/upscale like `scale=iw:ih` or `scale=iw*2:ih*2`
      }
      const shrunkByFormula = usesInputVar && (outW < inW - 1 || outH < inH - 1);
      const shrunkMeasured = inputDims.probed && (outW < inW - 1 || outH < inH - 1);
      const smallTarget = Math.min(outW, outH) <= 720 || Math.max(outW, outH) <= 960;
      const isVideoOnlyInput = Boolean(inputDims.isVideoInput && !inputDims.isImageInput);
      if (shrunkByFormula) {
        return { isDownscale: true, targetW: outW, targetH: outH, isVideoOnlyInput };
      }
      if (treatAsImageDownscale && (shrunkMeasured || !inputDims.probed)) {
        return { isDownscale: true, targetW: outW, targetH: outH, isVideoOnlyInput };
      }
      if (smallTarget) {
        if (!isAllowedDeliveryVideoScale(seg, outW, outH, cwd, config, { inputDims, fullCmd })) {
          return { isDownscale: true, targetW: outW, targetH: outH, isVideoOnlyInput };
        }
      }
    } else if (usesInputVar) {
      // Conservative fallback if a complex unparsed expression divides or scales `iw`/`ih` downward
      const exprNorm = normalizeFfmpegDimExpr(expr);
      if (/\bi[wh]\b\s*\//.test(exprNorm) || /\bi[wh]\b\s*\*\s*(?:0?\.\d+|\d+e-\d+)/i.test(exprNorm)) {
        return { isDownscale: true, targetW: 0, targetH: 0, isVideoOnlyInput: Boolean(inputDims.isVideoInput && !inputDims.isImageInput) };
      }
    }
  }

  // 2. -s / -s:0 / -s:v / -s:v:0 WxH OR named FFmpeg size preset (-s hvga, -s hqvga, -s hd720, -s hd1080, -s 1920x1080, etc.)
  const sRe = /(?:^|\s)-s(?::[^\s]+)?(?:\s+|=)["']?([A-Za-z0-9+-]+)["']?(?=\s|$|[;|&"'])/gi;
  while ((m = sRe.exec(seg)) !== null) {
    const raw = m[1].toLowerCase();
    let tw = 0;
    let th = 0;
    const wxh = raw.match(/^(\d+)x(\d+)$/);
    if (wxh) {
      tw = Number.parseInt(wxh[1], 10);
      th = Number.parseInt(wxh[2], 10);
    } else if (FFMPEG_SIZE_PRESETS[raw]) {
      [tw, th] = FFMPEG_SIZE_PRESETS[raw];
    }
    if (tw > 0 && th > 0) {
      if (isConfirmedUpscale(seg, tw, th, cwd)) continue;
      if (inputDims.probed && tw >= inW && th >= inH) continue;
      const shrunkMeasured = inputDims.probed && (tw < inW - 1 || th < inH - 1);
      const smallTarget = Math.min(tw, th) <= 720 || Math.max(tw, th) <= 960;
      const isVideoOnlyInput = Boolean(inputDims.isVideoInput && !inputDims.isImageInput);
      if (treatAsImageDownscale && (shrunkMeasured || !inputDims.probed)) {
        return { isDownscale: true, targetW: tw, targetH: th, isVideoOnlyInput };
      }
      if (smallTarget && !isAllowedDeliveryVideoScale(seg, tw, th, cwd, config, { inputDims, fullCmd })) {
        return { isDownscale: true, targetW: tw, targetH: th, isVideoOnlyInput };
      }
    }
  }

  return { isDownscale: false, targetW: 0, targetH: 0, isVideoOnlyInput: false };
}

function isMagickUpscaleOnly(seg, cwd) {
  const m = seg.match(/\s-(?:resize|thumbnail|scale|sample|adaptive-resize)\s+["']?([^\s"']+)["']?/i);
  if (!m) return false;
  const geom = m[1];
  // Percentage upscale (e.g. `200%`, `150%x150%`, `100%`)
  const pct = geom.match(/^(\d+(?:\.\d+)?)%(?:x(\d+(?:\.\d+)?)%)?$/i);
  if (pct) {
    const p1 = Number(pct[1]);
    const p2 = pct[2] != null ? Number(pct[2]) : p1;
    return p1 >= 100 && p2 >= 100;
  }
  // Explicit WxH upscale against existing input image
  const wxh = geom.match(/^(\d+)x(\d+)[!^><]?$/i);
  if (wxh) {
    const tw = Number.parseInt(wxh[1], 10);
    const th = Number.parseInt(wxh[2], 10);
    const paths = extractPathsFromText(seg, { includeRelative: true, cwd });
    if (paths.length > 0 && isConfirmedUpscale(seg, tw, th, cwd, paths[0])) {
      return true;
    }
  }
  return false;
}

// An image is actually read: loader APIs, imaging libraries (not plotting alone), or raster globs.
const PY_RASTER_LOAD_RE =
  /\b(?:Image\s*\.\s*open|ImageGrab|imread|imopen|read_image|decode_(?:image|png|jpeg|webp|bmp|gif)|load_img|new_from_file|new_from_buffer|frombuffer|frombytes)\b|\bImage\s*\(\s*filename\s*=/;
const PY_IMAGING_LIB_RE =
  /(?:^|[\s;"'(])(?:from|import)\s+(?:PIL|cv2|skimage|imageio|pyvips|wand|torchvision|kornia|tifffile)\b|\b(?:PIL\s*\.\s*Image|ImageOps|pyvips|torchvision|kornia|tf\s*\.\s*image)\b/;

// Downscale APIs that open the image file themselves: `matplotlib.image.thumbnail(infile, outfile)`, tkinter
// `PhotoImage(file=...)`, `pygame.image.load`, Qt `QImage("...")`/`QPixmap("...")`.
const PY_SELF_LOADING_RASTER_RE =
  /\bfrom\s+matplotlib(?:\s*\.\s*image)?\s+import\b[^\n]*\bthumbnail\b|\bPhotoImage\s*\([^()]{0,200}\bfile\s*=|\bpygame\s*\.\s*image\s*\.\s*load\s*\(|\bQ(?:Image|Pixmap)\s*\(\s*[^\s)]/;

function hasPythonRasterContext(seg) {
  return (
    PY_RASTER_LOAD_RE.test(seg) ||
    PY_IMAGING_LIB_RE.test(seg) ||
    PY_SELF_LOADING_RASTER_RE.test(seg) ||
    (/\bmatplotlib\s*\.\s*image\b/.test(seg) && /\bthumbnail\s*\(/.test(seg)) ||
    extractMediaGlobTokens(seg).some((g) => IMAGE_EXT_RE.test(g))
  );
}

/** Dimension count of a `.reshape(...)` argument list: `(h//4, 4, w//4, 4, 3)` / `((h//4, 4, w//4, 4, 3))` -> 5. */
function reshapeDimCount(inner) {
  let args = splitTopLevelArgs(inner).filter((a) => !/^\s*order\s*=/.test(a));
  if (args.length === 1) {
    const one = args[0].trim().replace(/^newshape\s*=\s*/, '');
    const tup = /^[([]([\s\S]*)[)\]]$/.exec(one);
    if (tup) args = splitTopLevelArgs(tup[1]);
  }
  return args.filter((a) => a.trim()).length;
}

const PY_REDUCE_CALL_RE = /\b(?:mean|nanmean|average|median|nanmedian|max|amax|nanmax|min|amin|nanmin|sum|nansum)\s*\(/;

/**
 * Block pooling through a 4+ axis reshape followed by a reduction: `a.reshape(h//4, 4, w//4, 4, 3).mean(axis=(1, 3))`,
 * `np.mean(a.reshape((h//4, 4, w//4, 4, 3)), axis=(1, 3))`. Two-axis reshapes (`x.reshape(-1, 24).mean(1)`) are ignored.
 */
function hasPythonBlockReduceReshape(seg) {
  const s = String(seg ?? '');
  const re = /\.\s*reshape\s*\(/g;
  let m;
  let n = 0;
  while ((m = re.exec(s)) !== null && n++ < 64) {
    const parsed = extractBalancedParens(s, m.index + m[0].length - 1, 512);
    if (!parsed || reshapeDimCount(parsed.inner) < 4) continue;
    if (/^\s*\.\s*(?:mean|nanmean|max|min|sum|median|std)\s*\(/.test(s.slice(parsed.endIdx + 1, parsed.endIdx + 40))) return true;
    // Reduction call that encloses the reshape: `np.mean(<...>.reshape(...), axis=...)`
    const before = s.slice(Math.max(0, m.index - 400), m.index);
    const callRe = new RegExp(PY_REDUCE_CALL_RE.source, 'g');
    let c;
    while ((c = callRe.exec(before)) !== null) {
      const openAbs = Math.max(0, m.index - 400) + c.index + c[0].length - 1;
      const enclosing = extractBalancedParens(s, openAbs, 1200);
      if (enclosing && enclosing.endIdx > parsed.endIdx) return true;
    }
  }
  return false;
}

/**
 * Linear-time detector for NumPy/tensor strided downsampling across two or more axes (`[::4, ::4]`,
 * `[0:h:2, 0:w:2]`, `[::step, ::step]`). Single-axis slices (`t[::10]`) are ordinary series thinning and are ignored.
 */
function hasPythonStridedDownsample(seg) {
  const s = String(seg ?? '');
  const len = s.length;
  for (let i = 0; i < len; i++) {
    if (s[i] !== '[') continue;
    const maxEnd = Math.min(len, i + 160);
    let closeIdx = -1;
    for (let j = i + 1; j < maxEnd; j++) {
      const ch = s[j];
      if (ch === '\n' || ch === '\r' || ch === '[') break;
      if (ch === ']') {
        closeIdx = j;
        break;
      }
    }
    if (closeIdx === -1) continue;
    const inner = s.slice(i + 1, closeIdx);
    if (!inner.includes(':')) continue;
    const dims = inner.split(',');
    if (dims.length < 2 || dims.length > 4) {
      i = closeIdx;
      continue;
    }
    let hasStridedDim = false;
    for (const dim of dims) {
      const colons = dim.split(':');
      if (colons.length !== 3) continue;
      const step = colons[2].trim();
      if (!step) continue;
      // Integer stride >= 2 (2..9, 10+, etc.) — excludes 1, +1, -1 (flips)
      if (/^\+?\d+$/.test(step)) {
        if (Number.parseInt(step, 10) >= 2) {
          hasStridedDim = true;
          break;
        }
        continue;
      }
      // Variable or arithmetic stride expression (e.g. `step`, `stride`, `k`, `s*2`, `int(scale)`)
      if (/^[A-Za-z_][A-Za-z0-9_.\s+\-*/()]*$/.test(step)) {
        hasStridedDim = true;
        break;
      }
    }
    // Multi-axis slicing is invalid on Python lists, so this is always ndarray/tensor downsampling
    if (hasStridedDim) return true;
    i = closeIdx;
  }
  return false;
}

/** Extract substring inside balanced `(...)` starting at `openIdx`, respecting quotes (bounded O(n)). */
const CLOSING_BRACKET = { '(': ')', '{': '}', '[': ']' };

/** The text between the bracket at `openIdx` (`(`, `{` or `[`) and its match, skipping quoted text. */
export function extractBalancedParens(str, openIdx, maxSpan = 2048) {
  const open = str[openIdx];
  const close = CLOSING_BRACKET[open];
  if (!close) return null;
  let depth = 0;
  let quote = null;
  const end = Math.min(str.length, openIdx + maxSpan);
  for (let i = openIdx; i < end; i++) {
    const ch = str[i];
    if (quote) {
      if ((ch === '\\' || ch === '`') && i + 1 < end) {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === open) {
      depth++;
    } else if (ch === close) {
      depth--;
      if (depth === 0) return { inner: str.slice(openIdx + 1, i), endIdx: i };
    }
  }
  return null;
}

/** Split a top-level comma-separated argument list while ignoring commas inside quotes or nested brackets. */
export function splitTopLevelArgs(argStr) {
  const s = String(argStr ?? '').trim();
  if (!s) return [];
  const args = [];
  let cur = '';
  let quote = null;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      cur += ch;
      if ((ch === '\\' || ch === '`') && i + 1 < s.length) {
        cur += s[++i];
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === '(') paren++;
    else if (ch === ')') paren = Math.max(0, paren - 1);
    else if (ch === '[') bracket++;
    else if (ch === ']') bracket = Math.max(0, bracket - 1);
    else if (ch === '{') brace++;
    else if (ch === '}') brace = Math.max(0, brace - 1);
    else if (ch === ',' && paren === 0 && bracket === 0 && brace === 0) {
      args.push(cur.trim());
      cur = '';
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) args.push(cur.trim());
  return args;
}

function isPlainNumericToken(tok) {
  return /^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$/.test(String(tok ?? '').trim());
}

function extractBalancedBraces(str, openIdx, maxSpan = 2048) {
  if (str[openIdx] !== '{') return null;
  let depth = 0;
  let quote = null;
  const end = Math.min(str.length, openIdx + maxSpan);
  for (let i = openIdx; i < end; i++) {
    const ch = str[i];
    if (quote) {
      if ((ch === '\\' || ch === '`') && i + 1 < end) {
        i++;
      } else if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '{') {
      depth++;
    } else if (ch === '}') {
      depth--;
      if (depth === 0) return { inner: str.slice(openIdx + 1, i), endIdx: i };
    }
  }
  return null;
}

function extractPsVarBindings(ctxNorm) {
  const bindings = new Map();
  const assignRe = /\$([A-Za-z_][A-Za-z0-9_]*)\s*=\s*/g;
  let m;
  let count = 0;
  while ((m = assignRe.exec(ctxNorm)) !== null && count < 64) {
    count++;
    const name = m[1].toLowerCase();
    const rhsStart = m.index + m[0].length;
    const rest = ctxNorm.slice(rhsStart, Math.min(ctxNorm.length, rhsStart + 1024));
    if (rest.startsWith('@{')) {
      const parsed = extractBalancedBraces(rest, 1);
      if (parsed) {
        bindings.set(name, { kind: 'hash', inner: parsed.inner });
      }
    } else if (rest.startsWith('@(')) {
      const parsed = extractBalancedParens(rest, 1);
      if (parsed) {
        bindings.set(name, { kind: 'array', args: splitTopLevelArgs(parsed.inner) });
      }
    } else if (rest.startsWith('(')) {
      const parsed = extractBalancedParens(rest, 0);
      if (parsed) {
        const innerArgs = splitTopLevelArgs(parsed.inner);
        bindings.set(name, {
          kind: innerArgs.length > 1 ? 'array' : 'scalar',
          raw: parsed.inner.trim(),
          args: innerArgs,
        });
      }
    } else {
      const endIdx = rest.search(/[;\r\n|}]/);
      const expr = (endIdx >= 0 ? rest.slice(0, endIdx) : rest).trim();
      const parts = splitTopLevelArgs(expr);
      bindings.set(name, { kind: parts.length > 1 ? 'array' : 'scalar', raw: expr, args: parts });
    }
  }
  return bindings;
}

function expandPsArgs(rawArgs, bindings, depth = 0) {
  if (!Array.isArray(rawArgs) || rawArgs.length === 0 || depth > 3) return rawArgs || [];
  if (rawArgs.length === 1) {
    const single = rawArgs[0].trim();
    if (single.startsWith('@(') && single.endsWith(')')) {
      const parsed = extractBalancedParens(single, 1);
      if (parsed && parsed.endIdx === single.length - 1) {
        return expandPsArgs(splitTopLevelArgs(parsed.inner), bindings, depth + 1);
      }
    }
    if (single.startsWith('(') && single.endsWith(')')) {
      const parsed = extractBalancedParens(single, 0);
      if (parsed && parsed.endIdx === single.length - 1) {
        const inner = splitTopLevelArgs(parsed.inner);
        if (inner.length > 1) return expandPsArgs(inner, bindings, depth + 1);
      }
    }
    const varM = single.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
    if (varM) {
      const bound = bindings.get(varM[1].toLowerCase());
      if (bound && Array.isArray(bound.args) && bound.args.length > 0) {
        return expandPsArgs(bound.args, bindings, depth + 1);
      }
    }
  }
  return rawArgs;
}

/**
 * Strict linear-time O(n) structural detector for PowerShell / .NET / C# / WIA imaging downscaling:
 * - `[System.Drawing.Bitmap]::new(...)`, `([type]'...Bitmap')::new(...)`, `::new.Invoke(...)`
 * - `New-Object System.Drawing.Bitmap` (any param order, `@(...)`, `$var` args, `@splat` hashtable)
 * - `[Activator]::CreateInstance([System.Drawing.Bitmap], @(...))` / `$var` / `.Invoke(...)`
 * - C# `Add-Type` `new Bitmap(img, ...)` / `new System.Drawing.Bitmap(...)`
 * - `.DrawImage(`, `.'DrawImage'(`, `.DrawImage.Invoke(`, `.GetThumbnailImage(`, `TransformedBitmap`, WIA `ImageProcess` Scale
 */
function detectDotNetDownscale(seg, fullCmd) {
  const s = String(seg ?? '').replace(/`[ \t]*\r?\n/g, ' ');
  const ctx = String(fullCmd ?? s).replace(/`[ \t]*\r?\n/g, ' ');

  if (/(?:\.|::)\s*['"]?(?:GetThumbnailImage|DrawImage|DrawImageUnscaledAndClipped)['"]?(?:\s*\.\s*Invoke)?\s*\(/i.test(s)) {
    return true;
  }
  if (/\b(?:TransformedBitmap|DecodePixelWidth|DecodePixelHeight|ScaledWidth|ScaledHeight)\b/i.test(s)) {
    return true;
  }
  if (/WIA\.ImageProcess/i.test(ctx) && /(?:\bScale\b|\bMaximumWidth\b|\bMaximumHeight\b|FilterInfos\s*\(\s*['"]Scale['"]\s*\))/i.test(ctx)) {
    return true;
  }
  if (
    /(?:System\.Drawing|ImageSharp|SkiaSharp|MagickImage|SKBitmap)/i.test(ctx) &&
    /(?:\.|::)\s*['"]?(?:Resize|Thumbnail|Scale)['"]?(?:\s*\.\s*Invoke)?\s*\(/i.test(s)
  ) {
    return true;
  }

  const hasBitmapTypeInCtx = /(?:System\.)?Drawing(?:\.Bitmap|\b)/i.test(ctx);
  const hasExistingImageCtx =
    /(?:FromFile|FromStream|Get-ChildItem|\bgci\b|\$_\.FullName|FromImage)/i.test(ctx) ||
    MEDIA_EXT_RE.test(ctx);
  const bindings = extractPsVarBindings(ctx);

  const isBitmapTypeExpr = (expr) => {
    const t = String(expr ?? '').trim();
    if (!t) return false;
    if (/(?:System\.)?Drawing\.Bitmap/i.test(t)) return true;
    if (hasBitmapTypeInCtx && /\bBitmap\b/i.test(t)) return true;
    const vm = t.match(/^\$([A-Za-z_][A-Za-z0-9_]*)$/);
    if (vm) {
      const bound = bindings.get(vm[1].toLowerCase());
      if (bound && typeof bound.raw === 'string' && /(?:(?:System\.)?Drawing\.)?Bitmap/i.test(bound.raw)) {
        return true;
      }
    }
    return false;
  };

  const isResizeBitmapArgs = (rawArgs) => {
    const args = expandPsArgs(rawArgs, bindings);
    if (args.length >= 3) {
      if (!isPlainNumericToken(args[0])) return true;
      if (isPlainNumericToken(args[2]) || hasExistingImageCtx) return true;
    }
    if (args.length === 2) {
      if (!isPlainNumericToken(args[0])) return true;
      if (hasExistingImageCtx) return true;
    }
    // Unresolved dynamic array variable (`New-Object System.Drawing.Bitmap -ArgumentList $unknownArgs`)
    // when an existing image was explicitly loaded in the same command via FromFile/FromStream
    if (
      args.length === 1 &&
      /^\$[A-Za-z_][A-Za-z0-9_]*$/.test(args[0]) &&
      !bindings.has(args[0].slice(1).toLowerCase()) &&
      /(?:FromFile|FromStream)/i.test(ctx)
    ) {
      return true;
    }
    return false;
  };

  // 1. Static `::new(` / `::new.Invoke(` on `[Bitmap]`, `([type]'...Bitmap')`, or `$T::new(`
  const staticNewRe = /::\s*['"]?new['"]?(?:\s*\.\s*Invoke)?\s*\(/gi;
  let m;
  while ((m = staticNewRe.exec(s)) !== null) {
    const before = s.slice(Math.max(0, m.index - 120), m.index).trimEnd();
    let targetMatchesBitmap = false;
    if (before.endsWith(']')) {
      const openBr = before.lastIndexOf('[');
      if (openBr >= 0) targetMatchesBitmap = isBitmapTypeExpr(before.slice(openBr));
    } else if (before.endsWith(')')) {
      const openPr = before.lastIndexOf('(');
      if (openPr >= 0) targetMatchesBitmap = isBitmapTypeExpr(before.slice(openPr));
    } else {
      const tokM = before.match(/(?:\$[A-Za-z_][A-Za-z0-9_]*|(?:(?:System\.)?Drawing\.)?Bitmap)$/i);
      if (tokM) {
        targetMatchesBitmap = tokM[0].startsWith('$') ? (hasBitmapTypeInCtx || isBitmapTypeExpr(tokM[0])) : isBitmapTypeExpr(tokM[0]);
      }
    }
    if (!targetMatchesBitmap) continue;
    const openIdx = m.index + m[0].length - 1;
    const parsed = extractBalancedParens(s, openIdx);
    if (!parsed) continue;
    const args = splitTopLevelArgs(parsed.inner);
    if (isResizeBitmapArgs(args)) return true;
  }

  // 2. C# `new Bitmap(...)` / `new System.Drawing.Bitmap(...)` (e.g. inside `Add-Type`)
  const csCtorRe = hasBitmapTypeInCtx
    ? /\bnew\s+(?:(?:System\.)?Drawing\.)?Bitmap\s*\(/gi
    : /\bnew\s+(?:System\.)?Drawing\.Bitmap\s*\(/gi;
  while ((m = csCtorRe.exec(s)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const parsed = extractBalancedParens(s, openIdx);
    if (!parsed) continue;
    const args = splitTopLevelArgs(parsed.inner);
    if (isResizeBitmapArgs(args)) return true;
  }

  // 3. `New-Object` (strict O(n): bounded 2048-char lookahead per match; supports `@(...)`, `$var` args, and `@splat`!)
  const newObjCallRe = /\bNew-Object\b/gi;
  while ((m = newObjCallRe.exec(s)) !== null) {
    const start = m.index + m[0].length;
    const windowTail = s.slice(start, Math.min(s.length, start + 2048));
    const stmtEnd = windowTail.search(/[;|}\r\n]/);
    const callBody = stmtEnd >= 0 ? windowTail.slice(0, stmtEnd) : windowTail;

    // 3a. PowerShell splatting: `New-Object @params`
    const splatM = callBody.match(/^\s*@([A-Za-z_][A-Za-z0-9_]*)\b/);
    if (splatM) {
      const bound = bindings.get(splatM[1].toLowerCase());
      if (bound && bound.kind === 'hash') {
        const typeValM = bound.inner.match(/\bType(?:Name)?\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s;}\r\n]+))/i);
        const typeVal = typeValM ? (typeValM[1] || typeValM[2] || typeValM[3] || '') : '';
        if (isBitmapTypeExpr(typeVal)) {
          const argValM = bound.inner.match(/\bArg(?:s|u(?:m(?:e(?:n(?:t(?:L(?:i(?:s(?:t)?)?)?)?)?)?)?)?)?\s*=\s*/i);
          if (argValM) {
            const afterEq = bound.inner.slice(argValM.index + argValM[0].length).trimStart();
            let argText = '';
            if (afterEq.startsWith('@(')) {
              const parsed = extractBalancedParens(afterEq, 1);
              argText = parsed ? parsed.inner : afterEq.slice(2);
            } else if (afterEq.startsWith('(')) {
              const parsed = extractBalancedParens(afterEq, 0);
              argText = parsed ? parsed.inner : afterEq.slice(1);
            } else {
              const cut = afterEq.search(/[;\r\n}]/);
              argText = cut >= 0 ? afterEq.slice(0, cut) : afterEq;
            }
            if (isResizeBitmapArgs(splitTopLevelArgs(argText))) return true;
          }
        }
      }
      continue;
    }

    const typeRe = hasBitmapTypeInCtx
      ? /(?:^|\s)(?:-Type(?:Name)?\s+)?["']?(?:(?:System\.)?Drawing\.)?Bitmap["']?(?=[\s(]|$)/i
      : /(?:^|\s)(?:-Type(?:Name)?\s+)?["']?(?:System\.)?Drawing\.Bitmap["']?(?=[\s(]|$)/i;
    const tm = typeRe.exec(callBody);
    if (!tm) continue;

    // Check explicit `-Arg...` parameter anywhere in the `New-Object` call first (handles reversed parameter order!)
    const argFlagM = /(?:^|\s)-Arg(?:s|u(?:m(?:e(?:n(?:t(?:L(?:i(?:s(?:t)?)?)?)?)?)?)?)?)?\b\s*/i.exec(callBody);
    let argText = '';
    if (argFlagM) {
      const afterFlag = callBody.slice(argFlagM.index + argFlagM[0].length).trimStart();
      if (afterFlag.startsWith('@(')) {
        const parsed = extractBalancedParens(afterFlag, 1);
        argText = parsed ? parsed.inner : afterFlag.slice(2);
      } else if (afterFlag.startsWith('(')) {
        const parsed = extractBalancedParens(afterFlag, 0);
        argText = parsed ? parsed.inner : afterFlag.slice(1);
      } else {
        const cutIdx = afterFlag.search(/\s+-[A-Za-z]/);
        argText = cutIdx >= 0 ? afterFlag.slice(0, cutIdx) : afterFlag;
      }
    } else {
      const afterType = callBody.slice(tm.index + tm[0].length).trimStart();
      if (afterType.startsWith('(')) {
        const parsed = extractBalancedParens(afterType, 0);
        argText = parsed ? parsed.inner : afterType.slice(1);
      } else if (afterType.startsWith('@(')) {
        const parsed = extractBalancedParens(afterType, 1);
        argText = parsed ? parsed.inner : afterType.slice(2);
      } else {
        const cutIdx = afterType.search(/\s+-[A-Za-z]/);
        argText = cutIdx >= 0 ? afterType.slice(0, cutIdx) : afterType;
      }
    }
    const args = splitTopLevelArgs(argText);
    if (isResizeBitmapArgs(args)) return true;
  }

  // 4. Reflection `[Activator]::CreateInstance([System.Drawing.Bitmap], @($b, 480, 270))` / `CreateInstance.Invoke(...)`
  const actRe = /\bCreateInstance(?:\s*\.\s*Invoke)?\s*\(/gi;
  while ((m = actRe.exec(s)) !== null) {
    const openIdx = m.index + m[0].length - 1;
    const parsed = extractBalancedParens(s, openIdx);
    if (!parsed) continue;
    const args = splitTopLevelArgs(parsed.inner);
    if (args.length >= 2 && isBitmapTypeExpr(args[0])) {
      if (isResizeBitmapArgs(args.slice(1))) return true;
    }
  }

  return false;
}

const PYTHON_BIN_RE =
  /(?:^|[\s"'\\/])(?:pythonw?(?:\d+(?:\.\d+)*)?|pypy3?|py)(?:\.exe)?(?:["'\s]|$)|(?:^|[\s"'\\/])(?:uv|poetry|pipenv|pdm|rye|hatch|conda)(?:\.exe)?\s+run\b/i;
const JS_RUNTIME_RE =
  /(?:^|[\s"'\\/])(?:node|bun|deno|tsx|npx|pnpx|sharp-cli)(?:\.(?:exe|cmd|bat))?(?:["'\s]|$)|\byarn(?:\.cmd)?\s+dlx\b/i;
const SHELL_INTERP_RE = /(?:^|[\s"'\\/])(?:powershell|pwsh|bash|sh|zsh|cmd)(?:\.exe)?(?:["'\s]|$)/i;
const JS_RASTER_LOAD_RE =
  /\b(?:loadImage|createImageBitmap|decodePNGFromStream|decodeJPEGFromStream|decodeImage)\s*\(|\bnew\s+Image\s*\(|\bImage\s*\.\s*decode\s*\(/;

/**
 * Decode PowerShell encoded-command payloads (`-EncodedCommand`, `-ec`, `-e`, `-enc`, `/EncodedCommand`,
 * Unicode dash switches `–ec`/`—ec`/`―ec`, AND inline `[Convert]::FromBase64String('...')`) for inspection.
 */
export function extractPsEncodedCommands(seg) {
  const s = String(seg ?? '');
  if (!/(?:^|[\s"'\\/])(?:powershell|pwsh)(?:\.exe)?(?:["'\s]|$)/i.test(s)) return [];
  const out = [];
  const seen = new Set();
  const pushDecoded = (rawB64) => {
    const b64 = String(rawB64 || '').replace(/\s+/g, '');
    if (!b64 || b64.length < 8 || b64.length % 4 === 1) return;
    try {
      const buf = Buffer.from(b64, 'base64');
      if (buf.length < 2) return;
      // Standard PowerShell EncodedCommand is UTF-16LE
      const u16 = buf.toString('utf16le').replace(/\0+$/, '').trim();
      if (u16 && /[A-Za-z0-9]/.test(u16) && !seen.has(u16)) {
        seen.add(u16);
        out.push(u16);
      }
      // Fallback: if odd-byte or ASCII UTF-8 payload was passed, inspect that too
      const u8 = buf.toString('utf8').replace(/\0/g, '').trim();
      if (u8 && u8 !== u16 && /^[\t\r\n\x20-\x7E]+$/.test(u8) && !seen.has(u8)) {
        seen.add(u8);
        out.push(u8);
      }
    } catch { /* ignore invalid base64 */ }
  };

  // PowerShell accepts ASCII `-`, `/`, and Unicode dashes (U+2010..U+2015, U+2212) as parameter prefixes,
  // including quoted switch tokens (`"-ec"`, `'-EncodedCommand'`, `"-en"`) and any unambiguous prefix of `-EncodedCommand` (`-e`, `-en`, `-enc`, ...)!
  const encRe =
    /(?:^|\s)["']?[-\/\u2010-\u2015\u2212](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)["']?(?:\s+|:)(?:"([A-Za-z0-9+/=\s]{8,32768})"|'([A-Za-z0-9+/=\s]{8,32768})'|([A-Za-z0-9+/=]{8,32768}))(?=\s|$|[;|&])/gi;
  let m;
  while ((m = encRe.exec(s)) !== null && out.length < 6) {
    pushDecoded(m[1] || m[2] || m[3]);
  }

  // Also decode inline `[Convert]::FromBase64String('...')` scriptblock obfuscation
  const fromB64Re = /\bFromBase64String\s*\(\s*(?:"([A-Za-z0-9+/=\s]{8,32768})"|'([A-Za-z0-9+/=\s]{8,32768})')\s*\)/gi;
  while ((m = fromB64Re.exec(s)) !== null && out.length < 6) {
    pushDecoded(m[1] || m[2]);
  }
  return out;
}

/**
 * An interpreter stage fed a file through a pipe (`cat launch.sh | bash`, `type job.py | python -`,
 * `Get-Content run.ps1 | powershell -`) runs that file: rewritten as the redirect it equals (`bash < launch.sh`), which
 * the script collectors already follow. Any other stage comes back unchanged.
 */
export function withPipedScriptFeed(stage, upstream) {
  if (!upstream || !classifyPipeInterpreter(stage)) return stage;
  const m = /^\s*(?:cat|type|more|Get-Content|gc)\s+(?:-(?:Raw|Path|LiteralPath)\s+)*["']?([^\s"'|;&<>]{1,512})["']?\s*$/i.exec(upstream);
  return m ? `${stage} < ${quoteShellTokens([m[1]])}` : stage;
}

export function classifyPipeInterpreter(stage) {
  if (PYTHON_BIN_RE.test(stage)) return 'python';
  if (JS_RUNTIME_RE.test(stage)) return 'js';
  if (SHELL_INTERP_RE.test(stage)) return 'shell';
  return null;
}

function checkSegmentRules(rawSeg, effectiveCwd, fullCmd, config, { onlyRuntime = null, ledger = null } = {}) {
  const allowAll = onlyRuntime === null || onlyRuntime === 'shell';
  // Inline Python (`python -c "import cv2 as cv; cv.resize(...)"`) is checked with its import aliases written out
  const seg = /\bimport\b/.test(rawSeg) && (onlyRuntime === 'python' || classifyPipeInterpreter(rawSeg) === 'python' || /(?:^|\n)[ \t]*(?:from[ \t]+[\w.]+[ \t]+)?import[ \t]/.test(rawSeg)) ? canonicalizePyAliases(rawSeg) : rawSeg;

  // 1. ffmpeg contact sheets (tile=, xstack, hstack, vstack) or downscaling (scale/zscale/scale_cuda/libplacebo/zoompan/v360/geq/-s/-filter_script/-/vf)
  if (allowAll && /(?:^|[\s"'\\/])ffmpeg(?:\.exe)?(?:["'\s]|$)/i.test(seg)) {
    const ffSeg = expandFfmpegFilterScriptFiles(seg, effectiveCwd);
    if (/\btile\s*=\s*(?:layout\s*=\s*)?\d+x\d+/i.test(ffSeg) || /\b(?:xstack|hstack|vstack)\b/i.test(ffSeg)) {
      return {
        rule: 'no-contact-sheet-cmd',
        reason:
          'Creating downscaled contact sheets or stitched grids with `ffmpeg` hides pixel-level defects. Use `visual-guard frames <video> --out <dir>` for lossless 1:1 native-resolution frame extraction instead.',
      };
    }

    const ds = detectFfmpegDownscale(ffSeg, effectiveCwd, config, fullCmd, ledger);
    if (ds.isDownscale && !isBenignAssetBuildOutput(ffSeg, config, effectiveCwd, { isVideoInput: ds.isVideoOnlyInput })) {
      return {
        rule: 'no-downscale-qc-cmd',
        reason:
          'Downscaling media with `ffmpeg` for visual inspection is blocked. Keep native 1:1 pixels: use `-c copy` for lossless video splits, or `visual-guard slice` / `visual-guard frames`.',
      };
    }
  }

  // 1.5. exiftool extracting embedded low-res thumbnails/previews (`-ThumbnailImage`/`-PreviewImage` with `-b`/`-w`)
  if (
    allowAll &&
    /(?:^|[\s"'\\/])exiftool(?:\.exe)?(?:["'\s]|$)/i.test(seg) &&
    /-(?:ThumbnailImage|PreviewImage|JpgFromRaw)\b/i.test(seg) &&
    /(?:^|\s)-(?:b|w)(?:\s|=|$)/i.test(seg)
  ) {
    if (!isBenignAssetBuildOutput(seg, config, effectiveCwd)) {
      return {
        rule: 'no-downscale-qc-cmd',
        reason:
          'Extracting embedded low-resolution thumbnails with `exiftool` for visual inspection is blocked. Use `visual-guard slice` for lossless 1:1 tiles.',
      };
    }
  }

  // 2. ImageMagick montage / resize / thumbnail / sample / resample / distort Resize / mogrify (supports quoted absolute paths)
  if (allowAll) {
    if (/(?:^|[\s"'\\/])montage(?:\.exe)?(?:["'\s]|$)/i.test(seg) || /(?:^|[\s"'\\/])magick(?:\.exe)?["']?\s+montage\b/i.test(seg)) {
      return {
        rule: 'no-contact-sheet-cmd',
        reason:
          'Creating contact sheets with `montage` is blocked. Use `visual-guard slice <image> --out <dir>` to inspect 1:1 native-pixel tiles.',
      };
    }
    if (
      /(?:^|[\s"'\\/])(?:magick|convert|mogrify)(?:\.exe)?(?:["'\s]|$)/i.test(seg) &&
      (/\s-(?:resize|thumbnail|scale|sample|adaptive-resize|interpolative-resize|liquid-rescale|resample|minify)\b/i.test(seg) ||
        /\s[+-]distort\s+["']?(?:Resize|Scale|SRT|ScaleRotateTranslate|Affine)\b/i.test(seg) ||
        /\.(?:png|jpe?g|webp|gif|bmp)\[\s*(?:\d+x\d*|\d*x\d+|\d+(?:\.\d+)?%)[!^><]?\s*\]/i.test(seg))
    ) {
      if (!isMagickUpscaleOnly(seg, effectiveCwd) && !isBenignAssetBuildOutput(seg, config, effectiveCwd)) {
        return {
          rule: 'no-downscale-qc-cmd',
          reason:
            'Downscaling images with ImageMagick (`-resize`/`-thumbnail`/`-scale`/`-sample`/`-resample`/`-minify`/`[WxH]`/`±distort`) is blocked. Use `visual-guard slice` for 1:1 native tiles.',
        };
      }
    }

    // 3. vips thumbnail/resize/shrink/reduce/similarity/affine/subsample / vipsthumbnail / ffmpegthumbnailer / sips / cwebp
    const isVipsResize = /\bvips(?:\.exe)?\s+resize\b/i.test(seg);
    let vipsResizeIsUpscale = false;
    if (isVipsResize) {
      const scaleTok = seg.match(/\bvips(?:\.exe)?\s+resize\s+\S+\s+\S+\s+(\d+(?:\.\d+)?)\b/i);
      if (scaleTok && Number(scaleTok[1]) >= 1) vipsResizeIsUpscale = true;
    }
    const isVipsSimilarity = /\bvips(?:\.exe)?\s+similarity\b/i.test(seg);
    let vipsSimIsUpscale = false;
    if (isVipsSimilarity) {
      const simScale = seg.match(/--scale(?:=|\s+)(\d+(?:\.\d+)?)\b/i);
      if (simScale && Number(simScale[1]) >= 1) vipsSimIsUpscale = true;
    }
    if (
      /\bvips(?:\.exe)?\s+(?:thumbnail|shrink[hv]?|reduce[hv]?|subsample|affine)\b/i.test(seg) ||
      (isVipsResize && !vipsResizeIsUpscale) ||
      (isVipsSimilarity && !vipsSimIsUpscale) ||
      /(?:^|[\s"'\\/])vipsthumbnail(?:\.exe)?(?:["'\s]|$)/i.test(seg) ||
      /(?:^|[\s"'\\/])ffmpegthumbnailer(?:\.exe)?(?:["'\s]|$)/i.test(seg) ||
      (/(?:^|[\s"'\\/])sips(?:\.exe)?(?:["'\s]|$)/i.test(seg) &&
        /\s(?:-Z|-z|--resampleWidth|--resampleHeight|--resampleHeightWidth|--resampleHeightWidthMax)\b/.test(seg)) ||
      (/(?:^|[\s"'\\/])cwebp(?:\.exe)?(?:["'\s]|$)/i.test(seg) && /\s-resize\b/i.test(seg))
    ) {
      if (!isBenignAssetBuildOutput(seg, config, effectiveCwd)) {
        return {
          rule: 'no-downscale-qc-cmd',
          reason:
            'Downscaling or generating thumbnails with `vips`/`vipsthumbnail`/`ffmpegthumbnailer`/`sips`/`cwebp` is blocked. Use `visual-guard slice` / `visual-guard frames` for 1:1 inspection.',
        };
      }
    }
  }

  // 4. Python downscaling of an image that is actually loaded (Pillow/ImageOps/OpenCV/skimage/NumPy/scipy/PyTorch/pyvips,
  // matplotlib imshow-family + savefig). Plotting data alone (pandas/NumPy charts, confusion-matrix heatmaps) is not image context.
  if ((allowAll || onlyRuntime === 'python') && PYTHON_BIN_RE.test(seg) && hasPythonRasterContext(seg)) {
    const hasMatplotlibRasterSave =
      /\b(?:imshow|matshow|figimage|pcolormesh|pcolorfast|spy)\s*\(/.test(seg) &&
      /(?:\bsavefig\s*\(|\bimsave\s*\(|\bPdfPages\b|\bprint_figure\s*\(|\.\s*save\s*\()/.test(seg);
    const hasPythonDownscaleOp =
      /\.(?:thumbnail|resize|shrink|rescale|draft|pyrDown|warpAffine|warpPerspective|subsample|scaled|scaledToWidth|scaledToHeight)\s*\(/i.test(seg) ||
      /\b(?:smoothscale|smoothscale_by|scale_by|rotozoom)\s*\(|\btransform\s*\.\s*scale\s*\(/.test(seg) ||
      /\.reduce\s*\(\s*(?:\d|\(|factor\s*=)/.test(seg) ||
      /\.transform\s*\(\s*(?:\(|size\s*=)|\.transform\s*\([^()]{0,160}\b(?:EXTENT|AFFINE|PERSPECTIVE|QUAD|MESH)\b/.test(seg) ||
      /\bImageOps\s*\.\s*(?:contain|fit|pad|scale|cover)\s*\(/.test(seg) ||
      /\b(?:resize|thumbnail|rescale|downscale_local_mean|resize_local_mean|block_reduce|pyramid_reduce|pyramid_gaussian|zoom|avg_pool2d|max_pool2d|adaptive_avg_pool2d|adaptive_max_pool2d)\s*\(/i.test(seg) ||
      /\binterpolate\s*\([^()]{0,240}\b(?:size|scale_factor)\s*=/.test(seg) ||
      /\bnn\s*\.\s*(?:AvgPool2d|MaxPool2d|AdaptiveAvgPool2d|AdaptiveMaxPool2d|Upsample)\s*\(/.test(seg) ||
      /\bgetattr\s*\([^,]{1,80},\s*['"](?:resize|thumbnail|reduce|draft|scale|rescale|shrink|transform)['"]\s*\)/.test(seg) ||
      hasMatplotlibRasterSave ||
      hasPythonBlockReduceReshape(seg) ||
      hasPythonStridedDownsample(seg);
    if (hasPythonDownscaleOp && !isBenignAssetBuildOutput(seg, config, effectiveCwd)) {
      return {
        rule: 'no-downscale-qc-cmd',
        reason:
          'Downscaling a loaded image in Python (`.thumbnail()`/`.resize()`/`.reduce()`/`.draft()`/`.transform()`/`rescale()`/block-mean `reshape`/strided slicing/`imshow`-family + `savefig`/pooling) is blocked. Use `visual-guard slice` for lossless 1:1 tiles.',
      };
    }
  }

  // 5. JS/TS runtimes (node, bun, deno, tsx, npx, pnpx, yarn dlx) with sharp / sharp-cli / jimp / gm / canvas
  if (allowAll || onlyRuntime === 'js') {
    const hasJsDownscaleOp =
      (/\bsharp\b/i.test(seg) && /\.resize\s*\(/i.test(seg)) ||
      (/\bsharp-cli\b/i.test(seg) && /\bresize\b/i.test(seg)) ||
      (/\bjimp\b/i.test(seg) && /\.(?:resize|scale|scaleToFit|contain|cover)\s*\(/i.test(seg)) ||
      (/\bgm\s*\(/i.test(seg) && /\.(?:resize|thumb|scale)\s*\(/i.test(seg)) ||
      (/\bimagescript\b/i.test(seg) && /\.(?:resize|scale|contain|cover|fit)\s*\(/.test(seg)) ||
      // canvas / @napi-rs/canvas / skia-canvas / pureimage: a loaded image drawn into a destination rectangle
      (JS_RASTER_LOAD_RE.test(seg) && /\bdrawImage\s*\(\s*[^,;\n]+(?:,[^,;\n]*){4,}/.test(seg));
    if (JS_RUNTIME_RE.test(seg) && hasJsDownscaleOp) {
      if (!isBenignAssetBuildOutput(seg, config, effectiveCwd)) {
        return {
          rule: 'no-downscale-qc-cmd',
          reason:
            'Downscaling images via JavaScript/TypeScript imaging tools (`sharp`/`sharp-cli`/`jimp`/`canvas`) is blocked. Use `visual-guard slice` for lossless 1:1 tiles.',
        };
      }
    }
  }

  // 6. Raster-image-to-PDF format laundering: embedding an oversized image into a PDF hides its pixels behind the
  // vision tool's PDF rasterization (`Image.open('big.png').save('big.pdf')`, reportlab `drawImage`/`drawInlineImage`,
  // PyMuPDF `insert_image`, fpdf `image()`, img2pdf, `magick big.png big.pdf`, Chrome `--print-to-pdf` of a wrapper page).
  // Documents that embed only small images (logos) or none, and plotted charts, are not laundering.
  const hasPdfTarget = /(?:["'\s=\\/]|^)[A-Za-z0-9_.:\\/{}$-]+\.pdf(?:["'\s;|&)]|$)|\bformat\s*=\s*['"]pdf['"]|,\s*['"]PDF['"]|--print-to-pdf(?:=|\s|$)|\bwkhtmltopdf\b/i.test(seg);
  if (hasPdfTarget) {
    const isPyPdfEmbed =
      (allowAll || onlyRuntime === 'python') &&
      PYTHON_BIN_RE.test(seg) &&
      (/\b(?:drawImage|drawInlineImage|ImageReader|insert_image|convert_to_pdf|img2pdf|write_pdf)\b/.test(seg) ||
        /\bplatypus\b[\s\S]{0,2000}\bImage\s*\(|\bfrom\s+reportlab\.platypus\s+import\b[^\n]*\bImage\b/.test(seg) ||
        /\b(?:pdf|fpdf|FPDF)\s*\.\s*image\s*\(/.test(seg) ||
        (PY_RASTER_LOAD_RE.test(seg) && /\.\s*save\s*\(|\bsavefig\s*\(|\bimsave\s*\(/.test(seg)));
    const isJsPdfEmbed =
      (allowAll || onlyRuntime === 'js') &&
      JS_RUNTIME_RE.test(seg) &&
      /\b(?:addImage|embedPng|embedJpg|drawImage|\.image\s*\()/.test(seg) &&
      /\b(?:jspdf|jsPDF|pdf-lib|PDFDocument|pdfkit)\b/.test(seg);
    const isCliPdfEmbed =
      allowAll &&
      (/(?:^|[\s"'\\/])(?:magick|convert|mogrify|img2pdf)(?:\.exe)?(?:["'\s]|$)/i.test(seg) ||
        /\bvips(?:\.exe)?\s+copy\b/i.test(seg));
    const isBrowserPdf =
      allowAll &&
      /(?:^|[\s"'\\/])(?:chrome|chromium|chromium-browser|google-chrome|msedge|brave|wkhtmltopdf)(?:\.exe)?(?:["'\s]|$)/i.test(seg) &&
      (/--print-to-pdf(?:=|\s|$)/i.test(seg) || /\bwkhtmltopdf\b/i.test(seg));
    let launders = false;
    if (isBrowserPdf) {
      launders = inspectBrowserInputForLocalMedia(seg, effectiveCwd, { maxSide: config.maxSide }).hasOversizedMedia;
    } else if (isPyPdfEmbed || isJsPdfEmbed || isCliPdfEmbed) {
      const verdict = assessEmbeddedRasterInputs(seg, effectiveCwd, config.maxSide);
      launders = verdict === 'oversized' || verdict === 'unknown';
    }
    if (launders) {
      return {
        rule: 'no-pdf-image-laundering',
        reason:
          'Embedding an image larger than the inspection limit into a PDF hides its pixels behind PDF rasterization/downscaling. Slice the original full-resolution image with `visual-guard slice <image>` instead.',
      };
    }
  }

  // 7. PowerShell / .NET imaging downscaling (structural constructor & API analysis)
  if (allowAll && detectDotNetDownscale(seg, fullCmd)) {
    if (!isBenignAssetBuildOutput(seg, config, effectiveCwd)) {
      return {
        rule: 'no-downscale-qc-cmd',
        reason:
          'Downscaling images via PowerShell/.NET (`System.Drawing.Bitmap`/`DrawImage`/`GetThumbnailImage`/`TransformedBitmap`) is blocked. Use `visual-guard slice` for lossless 1:1 tiles.',
      };
    }
  }

  return null;
}

/** Decode percent-encoded URLs safely (up to 2 passes to catch `%252E` double encoding). */
export function decodeUrlRepeated(raw) {
  let cur = String(raw ?? '');
  for (let k = 0; k < 2; k++) {
    if (!/%[0-9A-Fa-f]{2}/.test(cur)) break;
    try {
      const next = decodeURIComponent(cur);
      if (next === cur) break;
      cur = next;
    } catch {
      break;
    }
  }
  return cur;
}

const LOCAL_HTML_EXT_RE = /\.(?:x?html?|xht|svg)$/i;
const MAX_HTML_INSPECT_BYTES = 512 * 1024;
const MAX_WRAPPER_FILES = 12;
const MAX_WRAPPER_SIBLING_ENTRIES = 400;
const WRAPPER_MEDIA_EXT_RE = /\.(?:png|jpe?g|webp|gif|bmp|avif|mp4|mov|mkv|webm|avi|m4v)(?=$|[?#"'`)\s,;<>&|\\\]])/gi;
const WRAPPER_LINK_EXT_RE = /\.(?:css|m?js)(?=$|[?#"'`)\s,;<>&|\\\]])/gi;
// Script code pointing the page or an element at a URL it builds at run time (`location.href = dir + name`,
// `img.src = base + n`, `el.innerHTML = '<img src="' + p + '">'`, `a.href = p; a.click()`, `el.style.background =
// 'url(' + p + ')'`, `sheet.insertRule(...)`, `style.setProperty('background-image', ...)`), also written as a bracket
// property (`img['src'] = p`, `style['background-image'] = u`), an `Object.assign(el, { src: p })` object, an attribute
// or property named at run time (`setAttribute(attr, p)`), or markup parsed from a string (`createContextualFragment`):
// a single string literal is read as a path instead. Colour-only styles (`backgroundColor`, `background-color`) never
// show an image.
const JS_STRING_LITERAL = String.raw`(?:'[^'\n]*'|"[^"\n]*"|\x60[^\x60$\n]*\x60)`;
const NOT_ONE_LITERAL = String.raw`(?!\s*${JS_STRING_LITERAL}\s*(?:[;,)}<]|$))`;
const SINK_PROPERTY = String.raw`(?:src|srcset|srcdoc|poster|href|data|innerHTML|outerHTML|cssText|style|content|background(?![-_]?[cC]olor)[\w-]*|list-?[sS]tyle[\w-]*|border-?[iI]mage[\w-]*|mask[\w-]*)`;
const SCRIPT_DYNAMIC_SINK_RE = new RegExp(
  String.raw`(?:\blocation(?:\.href)?\s*\+?=(?!=)|\.\s*(?:src|srcset|srcdoc|poster|innerHTML|outerHTML)\s*\+?=(?!=)|\.(?:style\.)?background(?!Color\b)\w*\s*\+?=(?!=)|\.style(?:\.cssText)?\s*\+?=(?!=)|\.\s*href\s*\+?=(?!=)(?=[\s\S]*?\.click\s*\()|\[\s*['"\x60]${SINK_PROPERTY}['"\x60]\s*\]\s*\+?=(?!=)|\bObject\.assign\s*\([^;]{0,400}?[{,]\s*['"\x60]?${SINK_PROPERTY}['"\x60]?\s*:|\b(?:location\.(?:assign|replace)|window\.open|document\.write(?:ln)?|createContextualFragment|parseFromString)\s*\(|\binsertAdjacentHTML\s*\(\s*${JS_STRING_LITERAL}\s*,|\b(?:insertRule|appendRule|replaceSync)\s*\(|\.setProperty\s*\(\s*['"\x60](?:background(?!-color)[\w-]*|--[\w-]+|content|list-style[\w-]*|border-image[\w-]*|mask[\w-]*)['"\x60]\s*,|\bsetAttribute\s*\(\s*['"\x60](?:src|srcset|srcdoc|poster|href|xlink:href|style|data|background)['"\x60]\s*,|\b(?:setAttribute|setProperty)\s*\(\s*(?!['"\x60])[^,()]{1,80},)${NOT_ONE_LITERAL}`,
  'im',
);
// `object.data = dir + name` shows the file; any other `.data` is application state, so it counts next to an object/embed
const OBJECT_DATA_SINK_RE = new RegExp(String.raw`\.\s*data\s*\+?=(?!=)${NOT_ONE_LITERAL}`, 'm');
const OBJECT_ELEMENT_RE = /<(?:object|embed)\b|createElement\s*\(\s*['"\x60](?:object|embed)['"\x60]/i;
const WRAPPER_TOKEN_STOP_RE = /[\s"'`()<>=,;|]/;
export const LOOPBACK_URL_RE = /^https?:\/\/(?:localhost|127(?:\.\d{1,3}){1,3}|\[::1\]|0\.0\.0\.0)(?::\d{1,5})?(\/[^?#]*)?/i;
const UNPROBED_LARGE_IMAGE_BYTES = 4 * 1024 * 1024;

/** Walk back from a matched file extension to the start of its path token (`srcset`, CSS `url(...)`, JS literals). */
function wrapperTokenBefore(text, extIdx, extLen) {
  let i = extIdx;
  const floor = Math.max(0, extIdx - 512);
  while (i > floor && !WRAPPER_TOKEN_STOP_RE.test(text[i - 1])) i--;
  return text.slice(i, extIdx + extLen);
}

/**
 * Map a reference found in a wrapper page to a local path. Returns `{ path }`, `{ dynamic: true }` for paths built at
 * run time (`shots/${name}.png`, `'shots/' + name + '.png'`), or `null` for remote URLs. Loopback URLs map to `serverRoot`.
 */
function resolveWrapperRef(rawRef, baseDir, serverRoot) {
  let ref = String(rawRef ?? '').trim().replace(/^url\(/i, '');
  if (!ref) return null;
  if (/\$\{|[{}]/.test(ref) || /^\.[A-Za-z0-9]+$/.test(ref) || /^\+/.test(ref)) return { dynamic: true };
  const loop = LOOPBACK_URL_RE.exec(ref);
  if (loop) {
    const rel = decodeUrlRepeated(loop[1] || '/').replace(/^\/+/, '');
    return { path: normPath(rel || '.', serverRoot || baseDir) };
  }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(ref) && !/^file:/i.test(ref)) return null;
  if (/^\/\//.test(ref) || /^(?:data|blob|javascript|about):/i.test(ref)) return null;
  ref = decodeUrlRepeated(ref.replace(/[?#].*$/, ''));
  if (!ref || isNetworkUncPath(ref)) return null;
  if (/^file:/i.test(ref)) return { path: normPath(ref, baseDir) };
  if (/^\/[^/]/.test(ref) && serverRoot) {
    const viaRoot = normPath(ref.slice(1), serverRoot);
    if (viaRoot && safeExistsSync(viaRoot)) return { path: viaRoot };
  }
  return { path: normPath(ref, baseDir) };
}

function probeWrapperMediaOversized(absPath, maxSide) {
  if (!absPath || isUnsafeNetworkPath(absPath) || !safeExistsSync(absPath)) return false;
  if (VIDEO_EXT_RE.test(absPath)) return true;
  const info = scopedMemo('probeImage', pathKey(absPath), () => probeImage(absPath));
  if (info && info.width && info.height) return Math.max(info.width, info.height) > maxSide;
  try {
    return statSync(absPath).size > UNPROBED_LARGE_IMAGE_BYTES;
  } catch {
    return false;
  }
}

/** Oversized images next to a wrapper (its dir and direct subdirs), used when the page builds image paths at run time. */
function findOversizedSiblingImages(dir, maxSide) {
  const out = [];
  if (!dir || isUnsafeNetworkPath(dir)) return out;
  const dirs = [dir];
  let seenEntries = 0;
  for (let d = 0; d < dirs.length && seenEntries < MAX_WRAPPER_SIBLING_ENTRIES; d++) {
    let entries;
    try {
      entries = readdirSync(dirs[d], { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of entries) {
      if (++seenEntries > MAX_WRAPPER_SIBLING_ENTRIES) break;
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) {
        if (d === 0 && !/^(?:\.|node_modules$)/.test(ent.name)) dirs.push(join(dirs[d], ent.name));
        continue;
      }
      if (!ent.isFile() || !IMAGE_EXT_RE.test(ent.name)) continue;
      const full = join(dirs[d], ent.name);
      if (probeWrapperMediaOversized(full, maxSide)) out.push(normPath(full));
      if (out.length >= 16) return out;
    }
  }
  return out;
}

const NAMED_MARKUP_ENTITIES = { amp: '&', sol: '/', bsol: '\\', period: '.', colon: ':', lowbar: '_', hyphen: '-', dash: '-', lpar: '(', rpar: ')', quot: '"', apos: "'", lt: '<', gt: '>', num: '#', percnt: '%', quest: '?', equals: '=', nbsp: ' ' };

/** Decode HTML character references, CSS escapes (`\2f `), and JS escapes (`\x2f`, `/`) so encoded paths are seen. */
function decodeMarkupEscapes(text) {
  const fromCode = (n) => (Number.isFinite(n) && n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : '');
  let s = String(text ?? '');
  for (let pass = 0; pass < 2; pass++) {
    s = s
      .replace(/&#x([0-9a-f]{1,6});?/gi, (_, h) => fromCode(Number.parseInt(h, 16)))
      .replace(/&#(\d{1,7});?/g, (_, d) => fromCode(Number(d)))
      .replace(/&([a-z]{2,8});/gi, (m, name) => NAMED_MARKUP_ENTITIES[name.toLowerCase()] ?? m);
  }
  return s
    .replace(/\\u\{([0-9a-f]{1,6})\}|\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, (_, a, b, c) => fromCode(Number.parseInt(a || b || c, 16)))
    .replace(/\\([0-9a-f]{1,6})\s?/gi, (_, h) => fromCode(Number.parseInt(h, 16)))
    .replace(/\\([^\r\n0-9a-f])/gi, '$1');
}

function inspectDataImageUris(text, maxSide) {
  let found = false;
  let oversized = false;
  const re = /data:image\/[a-z0-9+.-]+;base64,([A-Za-z0-9+/=]{16,})/gi;
  let m;
  let n = 0;
  while ((m = re.exec(text)) !== null && n++ < 64) {
    found = true;
    let info = null;
    try {
      info = parseImageBuffer(Buffer.from(m[1].slice(0, 87_384), 'base64'));
    } catch { /* undecodable */ }
    if (info && info.width && info.height ? Math.max(info.width, info.height) > maxSide : m[1].length > 1_400_000) oversized = true;
  }
  return { found, oversized };
}

/**
 * Inspect a local HTML/SVG wrapper page (plus its linked stylesheets, `@import`s up to two hops, and local scripts)
 * for local media it displays: any attribute or literal (`src`, `srcset`, `data`, `poster`, `href`, `xlink:href`,
 * unquoted values, CSS `url(...)`, JS string/template literals, `data:image` URIs, loopback URLs).
 * `hasLocalMedia` reports any local media reference; with `maxSide`, `hasOversizedMedia` reports whether any referenced
 * or (for paths built at run time) neighbouring image is larger than `maxSide`, so small logos do not count.
 */
export function inspectLocalHtmlForMedia(rawPathOrUrl, cwd, { maxSide = 0, serverRoot = '' } = {}) {
  const result = { isLocalHtml: false, hasLocalMedia: false, hasOversizedMedia: false, mediaPaths: [], dynamic: false };
  if (!rawPathOrUrl || typeof rawPathOrUrl !== 'string') return result;
  const resolved = resolveWrapperRef(rawPathOrUrl.trim(), cwd, serverRoot || cwd);
  let localCandidate = resolved?.path;
  if (localCandidate && /[\\/]$/.test(rawPathOrUrl.replace(/[?#].*$/, '')) && LOOPBACK_URL_RE.test(rawPathOrUrl)) {
    localCandidate = join(localCandidate, 'index.html');
  }
  if (!localCandidate || !LOCAL_HTML_EXT_RE.test(localCandidate) || isUnsafeNetworkPath(localCandidate)) return result;
  result.isLocalHtml = true;
  const root = serverRoot || dirname(localCandidate);
  const seenMedia = new Set();
  const seenFiles = new Set();
  const queue = [{ path: localCandidate, hops: 0, kind: 'page' }];
  let pageRefDir = dirname(localCandidate);
  let objectDataSink = false;
  let objectElement = false;
  const addMedia = (abs) => {
    if (!abs || isUnsafeNetworkPath(abs)) return;
    const k = pathKey(abs);
    if (seenMedia.has(k)) return;
    seenMedia.add(k);
    result.mediaPaths.push(abs);
    result.hasLocalMedia = true;
    if (maxSide > 0 && probeWrapperMediaOversized(abs, maxSide)) result.hasOversizedMedia = true;
  };
  while (queue.length > 0 && seenFiles.size < MAX_WRAPPER_FILES) {
    const item = queue.shift();
    const fk = pathKey(item.path);
    if (seenFiles.has(fk)) continue;
    seenFiles.add(fk);
    let text;
    try {
      const st = statSync(item.path);
      if (!st.isFile() || st.size === 0 || st.size > MAX_HTML_INSPECT_BYTES) continue;
      text = readFileSync(item.path, 'utf8');
    } catch {
      continue;
    }
    // Scan the decoded text next to the original, so escaped paths are found and backslash paths still resolve
    const decodedText = decodeMarkupEscapes(text);
    if (decodedText !== text) text = `${text}\n${decodedText}`;
    const baseDir = dirname(item.path);
    // `<base href="shots/">` moves every relative URL of the page (and of its scripts) to that directory
    let refDir = baseDir;
    if (item.kind === 'page') {
      const baseM = /<base\b[^>]*?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i.exec(decodedText);
      const href = baseM ? (baseM[1] ?? baseM[2] ?? baseM[3] ?? '').trim() : '';
      const baseRef = href ? resolveWrapperRef(`${href.replace(/[?#].*$/, '')}_`, baseDir, root) : null;
      if (baseRef?.path) refDir = dirname(baseRef.path);
      pageRefDir = refDir;
    }
    const dataRes = inspectDataImageUris(text, maxSide || Number.MAX_SAFE_INTEGER);
    if (dataRes.found) result.hasLocalMedia = true;
    if (dataRes.oversized) result.hasOversizedMedia = true;
    WRAPPER_MEDIA_EXT_RE.lastIndex = 0;
    let m;
    let hits = 0;
    while ((m = WRAPPER_MEDIA_EXT_RE.exec(text)) !== null && hits++ < 512) {
      const tok = wrapperTokenBefore(text, m.index, m[0].length);
      if (/^data:/i.test(tok)) continue;
      // Scripts resolve relative URLs against the page, stylesheets against themselves
      const ref = resolveWrapperRef(tok, item.kind === 'script' ? pageRefDir : refDir, root);
      if (!ref) continue;
      if (ref.dynamic) {
        result.dynamic = true;
        continue;
      }
      addMedia(ref.path);
    }
    if (/\bcreateObjectURL\s*\(|\bdrawImage\s*\(|<canvas\b/i.test(text)) result.dynamic = true;
    if (item.kind !== 'style' && SCRIPT_DYNAMIC_SINK_RE.test(text)) result.dynamic = true;
    if (item.kind !== 'style' && OBJECT_DATA_SINK_RE.test(text)) objectDataSink = true;
    if (OBJECT_ELEMENT_RE.test(text)) objectElement = true;
    if (objectDataSink && objectElement) result.dynamic = true;
    if (item.hops < 2) {
      WRAPPER_LINK_EXT_RE.lastIndex = 0;
      let lm;
      let links = 0;
      while ((lm = WRAPPER_LINK_EXT_RE.exec(text)) !== null && links++ < 32) {
        const tok = wrapperTokenBefore(text, lm.index, lm[0].length);
        const ref = resolveWrapperRef(tok, refDir, root);
        if (!ref || ref.dynamic || !ref.path || isUnsafeNetworkPath(ref.path)) continue;
        queue.push({ path: ref.path, hops: item.hops + 1, kind: /\.css$/i.test(ref.path) ? 'style' : 'script' });
      }
    }
  }
  if (result.dynamic) {
    result.hasLocalMedia = true;
    const siblings = maxSide > 0 ? findOversizedSiblingImages(dirname(localCandidate), maxSide) : [];
    for (const sp of siblings) addMedia(sp);
    if (maxSide <= 0) result.hasOversizedMedia = true;
  }
  if (maxSide <= 0) result.hasOversizedMedia = result.hasLocalMedia;
  return result;
}

/**
 * Inspect browser CLI command arguments (`chrome --screenshot`, `chrome --print-to-pdf`, `playwright screenshot`)
 * after stripping output flags to determine whether any input URL/file is a local raster image (including
 * percent-encoded `%2E` URLs and loopback URLs served from `cwd`) or a local HTML/SVG wrapper displaying local media.
 * With `maxSide`, `hasOversizedMedia` only counts media larger than `maxSide`.
 */
export function inspectBrowserInputForLocalMedia(seg, cwd, { maxSide = 0 } = {}) {
  const s = String(seg ?? '').trim();
  const out = { hasLocalMedia: false, hasOversizedMedia: false, mediaPaths: [] };
  if (!s) return out;
  const isBrowserCmd =
    /(?:^|[\s"'\\/])(?:playwright(?:\.cmd|\.exe)?\s+screenshot\b|pythonw?(?:\d+(?:\.\d+)*)?(?:\.exe)?\s+[^\n;|&]*?-m\s+playwright\s+screenshot\b)/i.test(s) ||
    /(?:^|[\s"'\\/])(?:chrome|chromium|chromium-browser|google-chrome|msedge|brave|firefox)(?:\.exe)?(?:["'\s]|$)/i.test(s) ||
    /(?:^|[\s"'\\/])(?:wkhtmltoimage|wkhtmltopdf|shot-scraper|pageres|capture-website)(?:\.(?:exe|cmd|bat))?(?:["'\s]|$)/i.test(s);
  if (!isBrowserCmd) return out;
  let stripped = s
    .replace(/--(?:screenshot|print-to-pdf)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s]+)/gi, ' ')
    .replace(/--(?:screenshot|print-to-pdf)\s+(?:"[^"]*"|'[^']*'|[^\s]+)/gi, ' ')
    .replace(/--user-data-dir(?:=|\s+)(?:"[^"]*"|'[^']*'|[^\s]+)/gi, ' ');
  if (/\bplaywright\s+screenshot\b/i.test(stripped)) {
    stripped = stripped.replace(
      /\s+(?:"[^"]+\.(?:png|jpe?g|webp|gif|bmp|pdf)"|'[^']+\.(?:png|jpe?g|webp|gif|bmp|pdf)'|[^\s"']+\.(?:png|jpe?g|webp|gif|bmp|pdf))\s*$/i,
      ' ',
    );
  }
  if (/(?:^|[\s"'\\/])wkhtmltopdf/i.test(stripped)) {
    stripped = stripped.replace(/\s+(?:"[^"]+\.pdf"|'[^']+\.pdf'|[^\s"']+\.pdf)\s*$/i, ' ');
  }
  const seen = new Set();
  const addPath = (abs, oversized) => {
    out.hasLocalMedia = true;
    if (oversized) out.hasOversizedMedia = true;
    if (!abs) return;
    const k = pathKey(abs);
    if (!seen.has(k)) {
      seen.add(k);
      out.mediaPaths.push(abs);
    }
  };
  const tokRe = /"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s"';|&()<>]{1,512})/g;
  let m;
  while ((m = tokRe.exec(stripped)) !== null) {
    const rawTok = (m[1] || m[2] || m[3] || '').trim();
    if (!rawTok || rawTok.startsWith('-') || /[*?$()`]/.test(rawTok.replace(/\?.*$/, ''))) continue;
    const decTok = decodeUrlRepeated(rawTok.replace(/[?#].*$/, ''));
    if (!decTok) continue;
    if (MEDIA_EXT_RE.test(decTok)) {
      const ref = resolveWrapperRef(rawTok, cwd, cwd);
      const abs = ref?.path && !isUnsafeNetworkPath(ref.path) ? ref.path : null;
      // A browser pointed directly at a media file renders that file, so it is never a fresh page capture
      addPath(abs, true);
      continue;
    }
    if (LOCAL_HTML_EXT_RE.test(decTok) || (LOOPBACK_URL_RE.test(rawTok) && /\/$|\/[^/.]*$/.test(decTok))) {
      const htmlRes = inspectLocalHtmlForMedia(rawTok, cwd, { maxSide, serverRoot: cwd });
      if (htmlRes.hasLocalMedia) out.hasLocalMedia = true;
      if (htmlRes.hasOversizedMedia) out.hasOversizedMedia = true;
      for (const mp of htmlRes.mediaPaths) addPath(mp, false);
    }
  }
  if (maxSide <= 0) out.hasOversizedMedia = out.hasLocalMedia;
  return out;
}

const MAX_INSPECT_SCRIPT_BYTES = 512 * 1024;
const MAX_INSPECT_LARGE_SCRIPT_CAP = 16 * 1024 * 1024;
const MAX_INSPECT_SCRIPT_TOTAL_BYTES = 4 * 1024 * 1024;
const MAX_INSPECT_SCRIPT_FILES = 128;
const MAX_INSPECT_IMPORT_DEPTH = 5;
const LOCAL_SCRIPT_EXT_RE = /\.(py|pyw|mjs|cjs|js|ts|ps1|psm1|sh|bash|cmd|bat)$/i;
const NON_SCRIPT_FILE_EXT_RE =
  /\.(?:png|jpe?g|webp|gif|bmp|tiff?|ico|svg|mp4|mov|mkv|webm|avi|m4v|mp3|wav|flac|ogg|pdf|zip|gz|tgz|bz2|xz|7z|rar|exe|dll|so|dylib|bin|node|whl|egg|pyc|class|jar|db|sqlite|parquet|npy|npz|pkl|onnx|pt|pth|safetensors)$/i;
const PY_STDLIB_OR_THIRD_PARTY_RE =
  /^(?:os|sys|re|io|json|math|time|glob|pathlib|shutil|subprocess|argparse|collections|itertools|functools|typing|dataclasses|struct|base64|hashlib|tempfile|unittest|pytest|logging|datetime|random|copy|enum|abc|inspect|warnings|threading|multiprocessing|concurrent|asyncio|urllib|http|socket|ssl|email|csv|xml|html|sqlite3|zlib|gzip|zipfile|tarfile|site|importlib|pkgutil|textwrap|string|operator|decimal|fractions|statistics|contextlib|weakref|traceback|platform|stat|fnmatch|errno|signal|pprint|codecs|locale|uuid|secrets|hmac|PIL|Pillow|cv2|numpy|np|skimage|imageio|torch|torchvision|wand|pyvips|scipy|matplotlib|playwright|selenium|requests|httpx|pydantic|yaml|toml|tomllib|dotenv|click|typer|rich|tqdm|flask|fastapi|django|aiohttp|bs4|lxml|img2pdf|fitz|pymupdf|pypdf|reportlab|fpdf|pandas|pd|polars|seaborn|altair|bokeh|jinja2|orjson|attrs|loguru|runpy)$/i;

// Tokens that mark code worth keeping when only part of a very large script can be inspected:
// media loaders/writers, resampling and PDF/plot sinks, temp-dir writers, and dynamic code execution.
const SCRIPT_SINK_TOKEN_RE =
  /\b(?:thumbnail|resize|rescale|reduce|shrink|draft|pyrDown|downscale_local_mean|block_reduce|pyramid_reduce|reshape|interpolate|avg_pool2d|imshow|matshow|figimage|savefig|GetThumbnailImage|DrawImage|Bitmap|sharp|jimp|ffmpeg|magick|vips|drawImage|drawInlineImage|insert_image|img2pdf|Image|imread|imwrite|imsave|fromarray|tempfile|gettempdir|tmpdir|mkstemp|mkdtemp|exec|eval|runpy|SourceFileLoader|subprocess|system|spawn|execSync|readFileSync|import|require|from)\b/g;
const SCRIPT_SINK_WINDOW_BYTES = 1536;
const MAX_SCRIPT_SINK_WINDOWS = 96;

/**
 * Read a local script file with bounded memory. Files up to `MAX_INSPECT_SCRIPT_BYTES` are returned whole.
 * Larger files (up to `MAX_INSPECT_LARGE_SCRIPT_CAP`) are reduced to the head, the tail, and line-aligned windows
 * around every media/resampling/temp-dir/dynamic-execution token, so a helper hidden in the middle of a padded file
 * is still inspected; such reads are marked `truncated` so callers keep snapshot lineage tracking on.
 */
function readBoundedScriptContent(absPath, st) {
  if (st.size <= MAX_INSPECT_SCRIPT_BYTES) {
    return { content: readFileSync(absPath, 'utf8'), bytesRead: st.size, truncated: false };
  }
  if (st.size > MAX_INSPECT_LARGE_SCRIPT_CAP) {
    return { content: '', bytesRead: 0, truncated: true };
  }
  const text = readFileSync(absPath, 'utf8');
  const edge = Math.floor(MAX_INSPECT_SCRIPT_BYTES / 4);
  const parts = [text.slice(0, edge)];
  const tailStart = Math.max(edge, text.length - edge);
  let lastEnd = edge;
  let windows = 0;
  SCRIPT_SINK_TOKEN_RE.lastIndex = edge;
  let m;
  while ((m = SCRIPT_SINK_TOKEN_RE.exec(text)) !== null && m.index < tailStart) {
    if (windows >= MAX_SCRIPT_SINK_WINDOWS) break;
    let a = Math.max(lastEnd, m.index - SCRIPT_SINK_WINDOW_BYTES);
    let b = Math.min(tailStart, m.index + SCRIPT_SINK_WINDOW_BYTES);
    a = Math.max(lastEnd, text.lastIndexOf('\n', a) + 1);
    const nl = text.indexOf('\n', b);
    b = Math.min(tailStart, nl === -1 ? text.length : nl);
    if (b > a) {
      parts.push(text.slice(a, b));
      windows++;
      lastEnd = b;
    }
    SCRIPT_SINK_TOKEN_RE.lastIndex = Math.max(SCRIPT_SINK_TOKEN_RE.lastIndex, lastEnd);
  }
  parts.push(text.slice(tailStart));
  const content = parts.join('\n');
  return { content, bytesRead: content.length, truncated: true };
}

// Whole-evaluation read budget shared by every script inspection of one hook call (a runner graph can reference
// thousands of local modules). Entry scripts get most of it; import chains get a smaller share. Exhausting it marks
// the command as not fully inspected, which keeps snapshot taint, temp-dir tracking, and Read-time lineage on.
const MAX_EVAL_SCRIPT_READS = 256;
const MAX_EVAL_IMPORT_READS = 64;
const EVAL_SCRIPT_READ_BUDGET_MS = 600;
const SCRIPT_READ_OVER_BUDGET = Object.freeze({ overBudget: true });

function scriptReadBudget() {
  return scopedMemo('scriptReadBudget', '', () => ({ reads: 0, importReads: 0, deadline: Date.now() + EVAL_SCRIPT_READ_BUDGET_MS }));
}

function importReadBudgetExhausted() {
  const budget = scriptReadBudget();
  return budget.importReads >= MAX_EVAL_IMPORT_READS || budget.reads >= MAX_EVAL_SCRIPT_READS || Date.now() > budget.deadline;
}

/**
 * Per-evaluation cached stat + bounded read of a local script file (`null` when missing/unreadable/empty,
 * `SCRIPT_READ_OVER_BUDGET` when the evaluation's read budget is exhausted).
 */
function readScriptFileCached(absPath, { isImport = false } = {}) {
  return scopedMemo('scriptRead', absPath.toLowerCase(), () => {
    const budget = scriptReadBudget();
    if (budget.reads >= MAX_EVAL_SCRIPT_READS || (isImport && budget.importReads >= MAX_EVAL_IMPORT_READS) || Date.now() > budget.deadline) {
      return SCRIPT_READ_OVER_BUDGET;
    }
    budget.reads++;
    if (isImport) budget.importReads++;
    try {
      const st = statSync(absPath);
      if (!st.isFile() || st.size === 0) return null;
      return readBoundedScriptContent(absPath, st);
    } catch {
      return null;
    }
  });
}

const MAX_DECODED_PAYLOAD_BYTES = 4 * 1024 * 1024;

/** A script kept compressed or base64-encoded on disk, decoded the way the command decodes it before executing it. */
function readDecodedPayload(absPath, decoder) {
  try {
    const st = statSync(absPath);
    if (!st.isFile() || st.size === 0 || st.size > MAX_DECODED_PAYLOAD_BYTES) return SCRIPT_READ_OVER_BUDGET;
    const raw = readFileSync(absPath);
    let out;
    if (decoder.endsWith('decompress')) {
      const opts = { maxOutputLength: MAX_DECODED_PAYLOAD_BYTES };
      out = decoder.startsWith('gzip') ? gunzipSync(raw, opts) : inflateSync(raw, opts);
    } else {
      const text = raw.toString('latin1').replace(/\s+/g, '');
      out = Buffer.from(text, decoder.includes('b16') ? 'hex' : decoder.includes('urlsafe') ? 'base64url' : 'base64');
    }
    return { content: out.toString('utf8'), bytesRead: st.size, truncated: false };
  } catch {
    return SCRIPT_READ_OVER_BUDGET;
  }
}

/**
 * Printable strings of a compiled Python file (.pyc): the module, attribute and constant names its code refers to,
 * one per line. Bytecode cannot be checked like source, so callers treat it as opaque code.
 */
function readCompiledPythonStrings(absPath) {
  try {
    if (!absPath || isUnsafeNetworkPath(absPath) || !existsCached(absPath)) return null;
    const st = statSync(absPath);
    if (!st.isFile() || st.size > MAX_INSPECT_SCRIPT_BYTES) return null;
    const buf = readFileSync(absPath);
    const names = new Set(buf.toString('latin1').match(/[\x20-\x7e]{3,}/g) || []);
    // marshal strings: short ASCII ('z'/'Z' + 1-byte length) and ASCII/str ('a'/'A'/'u'/'t' + 4-byte length), any FLAG_REF bit
    for (let i = 0; i + 2 < buf.length && names.size < 20000; i++) {
      const type = buf[i] & 0x7f;
      let start = -1;
      let len = 0;
      if (type === 0x7a || type === 0x5a) {
        len = buf[i + 1];
        start = i + 2;
      } else if ((type === 0x61 || type === 0x41 || type === 0x75 || type === 0x74) && i + 5 <= buf.length) {
        len = buf.readUInt32LE(i + 1);
        start = i + 5;
      }
      if (start < 0 || len < 2 || len > 512 || start + len > buf.length) continue;
      const str = buf.toString('latin1', start, start + len);
      if (/^[\x20-\x7e]+$/.test(str)) names.add(str);
    }
    return { path: absPath, content: [...names].join('\n'), runtime: 'python', compiled: true };
  } catch {
    return null;
  }
}

// Names in compiled bytecode that show it loads or resamples images
const COMPILED_MEDIA_NAME_RE =
  /(?:^|\n)(?:PIL|cv2|skimage|imageio|pyvips|wand|torchvision|matplotlib|tkinter|pygame|imread|thumbnail|PhotoImage|resize|Image)(?:\n|$)/;

/** Whether opaque code shows image loading: visible source, or names listed by compiled bytecode it runs. */
function isOpaqueCodeMediaTied(seg, scripts) {
  return isMediaTiedCode([seg, ...scripts.filter((sc) => !sc.compiled).map((sc) => sc.content)].join('\n')) ||
    scripts.some((sc) => sc.compiled && COMPILED_MEDIA_NAME_RE.test(sc.content));
}

function existsCached(p) {
  return scopedMemo('exists', p, () => safeExistsSync(p));
}

const PY_INTERP_BIN_RE = /^(?:python(?:w)?(?:\d+(?:\.\d+)*)?|pypy\d?|py)(?:\.exe)?$/i;
const JS_INTERP_BIN_RE = /^(?:node|bun|deno|tsx|ts-node)(?:\.exe|\.cmd)?$/i;
const SH_INTERP_BIN_RE = /^(?:bash|sh|zsh|dash|ksh)(?:\.exe)?$/i;
const PS_INTERP_BIN_RE = /^(?:powershell|pwsh)(?:\.exe)?$/i;
const RUN_WRAPPER_BIN_RE = /^(?:env|time|nohup|nice|xvfb-run|caffeinate|uv|poetry|pipenv|pdm|rye|hatch|conda|micromamba|mamba)(?:\.exe)?$/i;

function tokenizeSegmentWords(seg, maxTokens = 48) {
  const out = [];
  const re = /"((?:[^"\\]|\\.)*)"|'([^']*)'|(<<<?|<|[^\s"'<>|;&]+)/g;
  let m;
  while ((m = re.exec(String(seg ?? ''))) !== null && out.length < maxTokens) {
    out.push(m[1] !== undefined ? { v: m[1], q: true } : m[2] !== undefined ? { v: m[2], q: true } : { v: m[3], q: false });
  }
  return out;
}

/**
 * Script files an interpreter segment executes even when they carry no script extension:
 * `python job.txt`, `python -u job`, `node job.txt`, `bash job`, `pwsh -File job.txt`, and stdin redirects
 * (`python < job.txt`, `python - < job.txt`, `bash < job`). Returns `{ raw, runtime }` entries.
 */
function extractInterpreterScriptArgs(seg) {
  const toks = tokenizeSegmentWords(seg);
  const out = [];
  let i = 0;
  while (i < toks.length && !toks[i].q && /^[A-Za-z_][A-Za-z0-9_]*=/.test(toks[i].v)) i++;
  // Skip launch wrappers (`uv run`, `poetry run`, `conda run -n env`, `env`, `time`)
  for (let guard = 0; guard < 4 && i < toks.length; guard++) {
    const b = basename(String(toks[i].v).replace(/\\/g, '/'));
    if (!RUN_WRAPPER_BIN_RE.test(b)) break;
    i++;
    while (i < toks.length && (toks[i].v === 'run' || /^-/.test(toks[i].v) || /^[A-Za-z_][A-Za-z0-9_]*=/.test(toks[i].v))) {
      if ((toks[i].v === '-n' || toks[i].v === '--name' || toks[i].v === '-p' || toks[i].v === '--with' || toks[i].v === '--python') && i + 1 < toks.length) i++;
      i++;
    }
  }
  if (i >= toks.length) return out;
  const bin = basename(String(toks[i].v).replace(/\\/g, '/'));
  const runtime = PY_INTERP_BIN_RE.test(bin) ? 'python' : JS_INTERP_BIN_RE.test(bin) ? 'js' : SH_INTERP_BIN_RE.test(bin) ? 'shell' : PS_INTERP_BIN_RE.test(bin) ? 'shell' : null;
  if (!runtime) return out;
  const isPs = PS_INTERP_BIN_RE.test(bin);
  let positionalDone = false;
  for (let j = i + 1; j < toks.length; j++) {
    const t = toks[j];
    if (!t.q && t.v === '<' && j + 1 < toks.length) {
      out.push({ raw: toks[j + 1].v, runtime });
      j++;
      continue;
    }
    if (!t.q && (t.v === '<<' || t.v === '<<<')) break;
    if (positionalDone) continue;
    const v = t.v;
    if (isPs) {
      if (/^[-/](?:f|file)$/i.test(v) && j + 1 < toks.length) {
        out.push({ raw: toks[j + 1].v, runtime: 'shell' });
        positionalDone = true;
        j++;
        continue;
      }
      if (/^[-/](?:c|command|ec|e|en|enc|encodedcommand)$/i.test(v)) positionalDone = true;
      continue;
    }
    if (runtime === 'python') {
      if (v === '-c' || v === '-m' || v === '-') {
        positionalDone = true;
        continue;
      }
      if ((v === '-W' || v === '-X' || v === '--check-hash-based-pycs') && j + 1 < toks.length) {
        j++;
        continue;
      }
    } else if (runtime === 'js') {
      if (/^(?:-e|--eval|-p|--print|-)$/.test(v)) {
        positionalDone = true;
        continue;
      }
      if (/^(?:-r|--require|--import|--loader|--experimental-loader|--env-file|-C|--conditions)$/.test(v) && j + 1 < toks.length) {
        j++;
        continue;
      }
      if (v === 'run' && j === i + 1 && /^(?:deno|bun)/i.test(bin)) continue;
    } else if (runtime === 'shell') {
      if (v === '-c' || v === '-s') {
        positionalDone = true;
        continue;
      }
      if (v === '-o' && j + 1 < toks.length) {
        j++;
        continue;
      }
    }
    if (v.startsWith('-')) continue;
    out.push({ raw: v, runtime });
    positionalDone = true;
  }
  return out;
}

const LAUNCH_HINT_RE = /\b(?:bash|sh|zsh|dash|ksh|ash|powershell|pwsh|cmd|Start-Process|saps|start|Start-Job|sajb|Start-ThreadJob|Invoke-Command|icm|find)\b|::\s*Start\s*\(/i;
// Words that run the command after them: wrappers (with their options) and shell keywords that open a statement
const LAUNCH_WRAPPER_RE = /^(?:nohup|setsid|env|time|nice|ionice|chrt|taskset|exec|timeout|xargs|stdbuf|sudo|doas|command|builtin|coproc|caffeinate|xvfb-run|unbuffer|&)$/;
const LAUNCH_WRAPPER_VALUE_OPT_RE = /^-(?:[ugCDIaSnp]|-(?:user|group|chdir|unset|signal|kill-after))$/;
const SHELL_STATEMENT_KEYWORD_RE = /^(?:if|then|elif|else|do|while|until|!|\{|\(|\(\(|function)$/;
const SHELL_PROGRAM_RE = /^(?:bash|sh|zsh|dash|ksh|ash)$/;
const PS_HOST_VALUE_OPTIONS = ['executionpolicy', 'windowstyle', 'inputformat', 'outputformat', 'version', 'workingdirectory', 'configurationname', 'custompipename', 'settingsfile', 'psconsolefile'];
const PS_HOST_VALUE_ALIASES = new Set(['ep', 'ex', 'w', 'if', 'of', 'o', 'v', 'wd', 'config']);
const START_PROCESS_PARAMS = ['filepath', 'argumentlist', 'workingdirectory', 'windowstyle', 'verb', 'credential', 'redirectstandardoutput', 'redirectstandarderror', 'redirectstandardinput', 'environment', 'wait', 'nonewwindow', 'passthru', 'loaduserprofile', 'usenewenvironment'];
const START_PROCESS_ALIASES = { path: 'filepath', pspath: 'filepath', args: 'argumentlist', runas: 'credential', rso: 'redirectstandardoutput', rse: 'redirectstandarderror', rsi: 'redirectstandardinput', nnw: 'nonewwindow', lup: 'loaduserprofile' };
const START_PROCESS_SWITCHES = new Set(['wait', 'nonewwindow', 'passthru', 'loaduserprofile', 'usenewenvironment']);
const DOTNET_PROCESS_START_RE = /\[\s*(?:System\.)?Diagnostics\.Process\s*\]\s*::\s*Start\s*\(/gi;

/** One shell word from offset `i` (blanks skipped) with its quotes removed: `{ value, start, end, quoted }`, or null. */
function readShellWord(s, i) {
  while (i < s.length && /\s/.test(s[i])) i++;
  if (i >= s.length) return null;
  const start = i;
  let value = '';
  let quoted = false;
  while (i < s.length && !/\s/.test(s[i])) {
    const ch = s[i];
    if (ch !== '"' && ch !== "'") {
      value += ch;
      i++;
      continue;
    }
    quoted = true;
    let j = i + 1;
    while (j < s.length && s[j] !== ch) j += ch === '"' && s[j] === '\\' ? 2 : 1;
    const body = s.slice(i + 1, Math.min(j, s.length));
    value += ch === '"' ? body.replace(/\\(["\\$`])/g, '$1') : body;
    i = j + 1;
  }
  return { value, start, end: Math.min(i, s.length), quoted };
}

/**
 * One PowerShell argument from offset `i`: a comma list of quoted or bare words, or `@(...)`. A variable, an expression,
 * or an expandable string makes it `dynamic`.
 */
function readPsArgList(s, i) {
  const items = [];
  let dynamic = false;
  for (let n = 0; n < 64; n++) {
    while (i < s.length && /[ \t]/.test(s[i])) i++;
    if (i >= s.length || /[;|\r\n)}]/.test(s[i])) break;
    const ch = s[i];
    if (ch === '@' && s[i + 1] === '(') {
      const p = extractBalancedParens(s, i + 1, 8192);
      if (!p) break;
      const inner = readPsArgList(p.inner.replace(/[\r\n]+/g, ','), 0);
      items.push(...inner.items);
      dynamic ||= inner.dynamic;
      i = p.endIdx + 1;
    } else if (ch === "'" || ch === '"') {
      let v = '';
      let j = i + 1;
      for (; j < s.length; j++) {
        if (s[j] === ch) {
          if (ch === "'" && s[j + 1] === "'") {
            v += "'";
            j++;
            continue;
          }
          break;
        }
        if (ch === '"' && s[j] === '`' && j + 1 < s.length) j++;
        v += s[j];
      }
      if (ch === '"' && /\$[\w{(]/.test(v)) dynamic = true;
      items.push(v);
      i = j + 1;
    } else {
      const m = /^[^\s,;|)}]+/.exec(s.slice(i, i + 1024));
      if (!m) break;
      if (/^[$(]/.test(m[0])) dynamic = true;
      items.push(m[0]);
      i += m[0].length;
    }
    let j = i;
    while (j < s.length && /[ \t]/.test(s[j])) j++;
    if (s[j] !== ',') break;
    i = j + 1;
  }
  return { items, end: i, dynamic };
}

function resolveStartProcessParam(name) {
  const n = name.toLowerCase();
  if (START_PROCESS_ALIASES[n]) return START_PROCESS_ALIASES[n];
  const hits = START_PROCESS_PARAMS.filter((p) => p.startsWith(n));
  return hits.length === 1 ? hits[0] : null;
}

/** `Start-Process` arguments from offset `i`: the program and arguments it starts, as one command line. */
function parseStartProcess(s, i) {
  const named = {};
  const positional = [];
  for (let n = 0; n < 32; n++) {
    while (i < s.length && /[ \t]/.test(s[i])) i++;
    if (i >= s.length || /[;|\r\n)}]/.test(s[i])) break;
    const pm = /^-([A-Za-z]+)(:?)/.exec(s.slice(i, i + 64));
    if (pm) {
      i += pm[0].length;
      const name = resolveStartProcessParam(pm[1]);
      if (START_PROCESS_SWITCHES.has(name)) {
        // `-Wait:$false` or `-Wait:$Wait` may not wait: only a bare switch or a literal `$true` proves it
        let on = true;
        if (pm[2]) {
          const v = readPsArgList(s, i);
          i = v.end;
          on = v.items.length === 1 && /^(?:\$true|1)$/i.test(v.items[0]);
        } else if (name === 'wait') {
          const next = /^[ \t]*(\$\w+|\()/.exec(s.slice(i, i + 64));
          if (next) on = /^\$true$/i.test(next[1]);
        }
        named[name] = on;
        continue;
      }
      const v = readPsArgList(s, i);
      i = v.end;
      if (name) named[name] = v;
      continue;
    }
    const v = readPsArgList(s, i);
    if (v.end === i) break;
    i = v.end;
    positional.push(v);
  }
  const file = named.filepath ?? positional.shift();
  const args = named.argumentlist ?? positional.shift();
  const prog = file && !file.dynamic ? file.items[0] : '';
  if (!prog) return null;
  const cwd = named.workingdirectory && !named.workingdirectory.dynamic ? named.workingdirectory.items[0] || '' : '';
  return {
    cmd: [/\s/.test(prog) ? `"${prog}"` : prog, ...(args && !args.dynamic ? args.items : [])].join(' ').trim(),
    shell: 'exec',
    cwd,
    wait: named.wait === true,
  };
}

/** cmd's `start [/options] ["title"] program args` from offset `i`: the command it starts. */
function parseCmdStart(s, i) {
  let titleSkipped = false;
  for (let n = 0; n < 16; n++) {
    const w = readShellWord(s, i);
    if (!w) return null;
    if (!w.quoted && /^\/\/?(?:d|node|affinity)$/i.test(w.value)) {
      const v = readShellWord(s, w.end);
      if (!v) return null;
      i = v.end;
    } else if (!w.quoted && /^\/\/?[A-Za-z]+$/.test(w.value)) {
      i = w.end;
    } else if (w.quoted && !titleSkipped && readShellWord(s, w.end)) {
      titleSkipped = true;
      i = w.end;
    } else {
      return s.slice(w.start).trim();
    }
  }
  return null;
}

/** The rest of `s` from offset `i` as one command: a single quoted word loses its quotes, a script block its braces. */
function restAsCommand(s, i) {
  const rest = s.slice(i).trim();
  const w = readShellWord(rest, 0);
  const text = w && w.quoted && w.end >= rest.length ? w.value : rest;
  return text.trim().replace(/^&\s*(?=\{)/, '').replace(/^\{([\s\S]*)\}$/, '$1').trim();
}

/**
 * Commands a segment hands to another shell or starts as a process, as flat command lines: the string of `bash -c`,
 * `sh -lc`, `powershell -Command`, `pwsh -c` and `cmd /c`, and the program and arguments of `Start-Process` (`-FilePath`,
 * `-ArgumentList` lists or strings), of `[Diagnostics.Process]::Start(...)` and of cmd's `start`. Each entry is
 * `{ cmd, shell, cwd }`: `shell` is the language `cmd` is written in ('sh', 'ps', 'cmd', or 'exec' for a program and
 * its arguments), `cwd` a `-WorkingDirectory`.
 */
export function extractLaunchedCommands(seg) {
  const s = String(seg ?? '');
  const out = [];
  if (!LAUNCH_HINT_RE.test(s)) return out;
  for (const m of s.matchAll(DOTNET_PROCESS_START_RE)) {
    const p = extractBalancedParens(s, m.index + m[0].length - 1, 4096);
    const lits = p ? splitTopLevelArgs(p.inner).map((a) => /^(?:'([^']*)'|"([^"$`]*)")$/.exec(a)) : [];
    if (lits.length > 0 && lits.every(Boolean)) out.push({ cmd: lits.map((l) => l[1] ?? l[2]).join(' '), shell: 'exec', cwd: '' });
    if (out.length >= 4) break;
  }
  // The program word comes after `$x =`, environment assignments, statement keywords (`if`, `then`, `do`, `!`, a case
  // pattern `x)`, a function head `f() {`) and run wrappers with their options (`nohup`, `timeout 10`, `command`,
  // `coproc`, `sudo -u u`, PowerShell `&`)
  let i = /^[\s({]*(?:case\s+\S+\s+in\s+)?(?:\$[\w:]+\s*=\s*)?/.exec(s)[0].length;
  for (let n = 0; n < 16; n++) {
    const w = readShellWord(s, i);
    if (!w) break;
    const base = w.value.replace(/\\/g, '/').replace(/^.*\//, '').replace(/\.exe$/i, '').toLowerCase();
    if (!w.quoted && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w.value) || SHELL_STATEMENT_KEYWORD_RE.test(w.value) || /^[^()\s]+\)$|^[A-Za-z_][\w-]*\(\)\{?$/.test(w.value))) {
      i = w.end;
      continue;
    }
    if (LAUNCH_WRAPPER_RE.test(base)) {
      // `command -v bash` only looks the program up
      if (base === 'command' && /^\s*-[vV]\b/.test(s.slice(w.end))) break;
      i = w.end;
      for (let o = readShellWord(s, i); o && !o.quoted && /^(?:-\S*|\d+(?:\.\d+)?[smhd]?|[A-Za-z_][A-Za-z0-9_]*=.*)$/.test(o.value); o = readShellWord(s, i)) {
        i = o.end;
        if (LAUNCH_WRAPPER_VALUE_OPT_RE.test(o.value)) i = readShellWord(s, i)?.end ?? i;
      }
      continue;
    }
    if (SHELL_PROGRAM_RE.test(base)) {
      // Every option comes before the command string: long ones (`--login`, `--rcfile f`), clusters (`-lc`, `-ec`),
      // and `-o`/`-O` with their values; `-c` anywhere among them makes the first operand the command string
      let sawC = false;
      for (let j = w.end, o = readShellWord(s, j); o; o = readShellWord(s, j)) {
        if (o.quoted || !/^[-+]./.test(o.value) || o.value === '--') {
          const c = !o.quoted && o.value === '--' ? readShellWord(s, o.end) : o;
          if (sawC && c) out.push({ cmd: c.value, shell: 'sh', cwd: '' });
          break;
        }
        j = o.end;
        if (o.value.startsWith('--')) {
          if (/^--(?:rcfile|init-file)$/.test(o.value)) j = readShellWord(s, j)?.end ?? j;
          continue;
        }
        if (/^-[A-Za-z]*c/.test(o.value)) sawC = true;
        if (/^[-+][A-Za-z]*[oO]$/.test(o.value)) j = readShellWord(s, j)?.end ?? j;
      }
    } else if (base === 'powershell' || base === 'pwsh') {
      for (let j = w.end, o = readShellWord(s, j); o; o = readShellWord(s, j)) {
        if (o.quoted || !/^[-/][A-Za-z]/.test(o.value)) {
          if (!/\.ps1$/i.test(o.value)) out.push({ cmd: restAsCommand(s, o.start), shell: 'ps', cwd: '' });
          break;
        }
        const name = o.value.slice(1).replace(/:.*$/, '').toLowerCase();
        if (name === 'c' || (name.length >= 3 && 'command'.startsWith(name))) {
          out.push({ cmd: restAsCommand(s, o.end), shell: 'ps', cwd: '' });
          break;
        }
        // A script file or an encoded payload (decoded elsewhere) ends the inline command line
        if ('file'.startsWith(name) || name === 'e' || name === 'ec' || (name.length >= 2 && 'encodedcommand'.startsWith(name))) break;
        j = o.end;
        if (!o.value.includes(':') && (PS_HOST_VALUE_ALIASES.has(name) || (name.length >= 2 && PS_HOST_VALUE_OPTIONS.some((p) => p.startsWith(name))))) {
          j = readShellWord(s, j)?.end ?? j;
        }
      }
    } else if (base === 'cmd') {
      for (let j = w.end, o = readShellWord(s, j); o && !o.quoted && /^\/\/?[A-Za-z]/.test(o.value); o = readShellWord(s, j)) {
        if (/^\/\/?[ck]$/i.test(o.value)) {
          out.push({ cmd: restAsCommand(s, o.end), shell: 'cmd', cwd: '' });
          break;
        }
        j = o.end;
      }
    } else if (base === 'start-process' || base === 'saps' || (base === 'start' && /^\s*-[A-Za-z]/.test(s.slice(w.end)))) {
      const sp = parseStartProcess(s, w.end);
      if (sp) out.push(sp);
    } else if (base === 'start') {
      const c = parseCmdStart(s, w.end);
      if (c) out.push({ cmd: c, shell: 'exec', cwd: '' });
    } else if (PS_BLOCK_RUNNER_RE.test(base)) {
      // A job or remote command runs its script block (or script file) as PowerShell code of its own
      for (let j = s.indexOf('{', w.end); j !== -1 && out.length < 8; j = s.indexOf('{', j + 1)) {
        const b = extractBalancedParens(s, j, 16384);
        if (!b) break;
        out.push({ cmd: b.inner.trim(), shell: 'ps', cwd: '' });
        j = b.endIdx;
      }
      const fp = /\s-(?:FilePath|f)\s+(?:'([^'\r\n]+)'|"([^"$`\r\n]+)"|([^\s;|)}'"]+))/i.exec(s.slice(w.end));
      if (fp) out.push({ cmd: `& '${(fp[1] ?? fp[2] ?? fp[3]).replace(/'/g, "''")}'`, shell: 'ps', cwd: '' });
    } else if (base === 'find') {
      // `find ... -exec cmd {} \;` runs cmd once per match (`-execdir`, `-ok` alike)
      for (let o = readShellWord(s, w.end); o; o = readShellWord(s, o.end)) {
        if (o.quoted || !/^-(?:exec|execdir|ok|okdir)$/.test(o.value)) continue;
        const words = [];
        for (let a = readShellWord(s, o.end); a && !(!a.quoted && /^(?:\\?;|\+)$/.test(a.value)); a = readShellWord(s, a.end)) {
          words.push(a.value);
          o = a;
        }
        if (words.length > 0) out.push({ cmd: quoteShellTokens(words), shell: 'exec', cwd: '' });
      }
    }
    break;
  }
  return out;
}

// Cmdlets that run a script block or script file: jobs, thread jobs, and Invoke-Command (locally or `-AsJob`)
const PS_BLOCK_RUNNER_RE = /^(?:start-job|sajb|start-threadjob|invoke-command|icm)$/;

// Programs that serve files from disk as they are, running none of the project's code
const STATIC_SERVE_PROGRAM_RE = /^(?:http-server|serve|live-server|sirv|sirv-cli|static-server|local-web-server|ws|five-server|lite-server|miniserve)$/;
const STATIC_SERVE_MODULE_RE = /^(?:http\.server|simplehttpserver)$/;
// Servers that import the application named by a `module:attr` argument
const APP_SPEC_SERVER_RE = /^(?:uvicorn|gunicorn|hypercorn|daphne|granian|waitress-serve)$/;
const APP_SPEC_RE = /^[A-Za-z_][\w.]*:[A-Za-z_][\w.]*(?:\(.*\))?$/;
// Servers that run the script file named in their arguments (`streamlit run app.py`, `pm2 start server.js`)
const SCRIPT_SERVER_RE = /^(?:streamlit|chainlit|solara|gradio|panel|bokeh|nodemon|pm2|forever)$/;
// Dev servers and watchers that load a project's config and sources when the project has them: the files that show
// it does, and the subcommands that serve or watch (an empty name is the bare program)
const PROJECT_DEV_SERVERS = {
  next: [/^(?:dev|start)$/, 'next.config.js', 'next.config.mjs', 'next.config.ts', 'pages', 'app', 'src', 'middleware.ts', 'middleware.js', 'instrumentation.ts', 'instrumentation.js'],
  nuxt: [/^(?:dev|preview|start)$/, 'nuxt.config.ts', 'nuxt.config.js', 'pages', 'server', 'plugins', 'app.vue'],
  nuxi: [/^(?:dev|preview|start)$/, 'nuxt.config.ts', 'nuxt.config.js', 'pages', 'server', 'plugins', 'app.vue'],
  astro: [/^(?:dev|preview|start)$/, 'astro.config.mjs', 'astro.config.ts', 'astro.config.js', 'src'],
  remix: [/^dev$/, 'remix.config.js', 'app'],
  storybook: [/^(?:dev|start)$/, '.storybook'],
  'start-storybook': [/^/, '.storybook'],
  gatsby: [/^(?:develop|serve)$/, 'gatsby-config.js', 'gatsby-config.ts', 'gatsby-node.js', 'gatsby-node.ts', 'src'],
  'svelte-kit': [/^(?:dev|preview)$/, 'svelte.config.js', 'src'],
  ng: [/^(?:serve|s)$/, 'angular.json'],
  parcel: [/^(?:|serve|watch)$/, '.parcelrc', 'src'],
  eleventy: [/^$/, '.eleventy.js', 'eleventy.config.js', 'eleventy.config.mjs', 'eleventy.config.cjs', '_data'],
  docusaurus: [/^(?:start|serve)$/, 'docusaurus.config.js', 'docusaurus.config.ts'],
  webpack: [/^(?:serve|watch)$/, 'webpack.config.js', 'webpack.config.mjs', 'webpack.config.cjs', 'webpack.config.ts'],
  'webpack-dev-server': [/^/, 'webpack.config.js', 'webpack.config.mjs', 'webpack.config.cjs', 'webpack.config.ts'],
  vite: [/^(?:|dev|serve|preview)$/, 'vite.config.js', 'vite.config.mjs', 'vite.config.cjs', 'vite.config.ts', 'vite.config.mts', 'vite.config.cts'],
};
// Servers whose project code this hook cannot follow: templates and plugins in other languages, settings modules named
// in strings, notebooks, CGI and PHP scripts
const OPAQUE_APP_SERVER_RE = /^(?:hugo|jekyll|rails|pserve|jupyter|jupyter-lab|jupyter-notebook|jupyterlab|notebook|voila|uwsgi|sanic)$/;
// Python interpreter options that take a value (`-X utf8`, `-W ignore`)
const PY_VALUE_OPTION_RE = /^-(?:X|W|-check-hash-based-pycs)$/;
const OPAQUE_APP = Object.freeze({ kind: 'app', runtime: 'python', entries: [], unresolved: true });

/** `module:attr`, `module`, `pkg.mod`, `dir/app.py` → the local Python file it names, relative to `base` ('' when none exists). */
function resolvePythonAppFile(spec, base) {
  const mod = String(spec ?? '').replace(/:.*$/, '').trim();
  if (!mod) return '';
  const cands = /[\\/]|\.py$/i.test(mod) ? [/\.py$/i.test(mod) ? mod : `${mod}.py`] : [`${mod.replace(/\./g, '/')}.py`, `${mod.replace(/\./g, '/')}/__init__.py`];
  for (const c of cands) {
    const abs = normPath(c, base);
    if (abs && existsCached(abs)) return abs;
  }
  return '';
}

/** The value of `name` in a dotenv file (`.flaskenv`, `.env`) in `dir`, or ''. */
function readDotenvValue(dir, file, name) {
  const abs = normPath(file, dir);
  if (!abs || !existsCached(abs)) return '';
  const content = readScriptFileCached(abs, { isImport: true })?.content || '';
  return (new RegExp(String.raw`^[ \t]*(?:export[ \t]+)?${name}[ \t]*=[ \t]*["']?([^"'\r\n#]+)`, 'm').exec(content) || [])[1]?.trim() || '';
}

/** The value given to the first option `re` matches (`--opt v` or `--opt=v`), or ''. */
function optionValue(args, re) {
  const k = args.findIndex((w) => re.test(w));
  return k === -1 ? '' : args[k].includes('=') ? args[k].replace(/^[^=]*=/, '') : args[k + 1] || '';
}

/**
 * What a server or watcher stage runs: null when it is no server this hook knows; `{ kind: 'static' }` when it serves
 * or rebuilds files and runs none of the project's code (`python -m http.server`, `npx serve`, `tsc --watch`, a dev
 * server in a project with no config or sources); `{ kind: 'app', runtime, entries, unresolved }` when it runs the
 * project's code, starting at `entries` (files inspected like scripts: the module of `flask --app x`, `uvicorn x:app`,
 * `fastapi run x.py`, `streamlit run x.py`, a Vite config), `unresolved` when that code cannot be found or followed.
 * Launch forms are normalized first: environment assignments, run wrappers (`npx`, `uv run`), `.exe`/`.cmd` suffixes,
 * interpreter options (`python -u -X utf8 -m`, `py -3 -m`).
 */
export function classifyServerStage(seg, cwd, fullCmd = '') {
  const toks = tokenizeSegmentWords(seg, 64);
  const env = {};
  const word = (k) => (toks[k] ? toks[k].v : '');
  const bin = (k) => basename(word(k).replace(/\\/g, '/')).replace(/\.(?:exe|cmd|bat|ps1)$/i, '').toLowerCase();
  let i = 0;
  for (let guard = 0; guard < 8 && i < toks.length; guard++) {
    const asg = !toks[i].q && /^([A-Za-z_]\w*)=(.*)$/.exec(word(i));
    const b = bin(i);
    if (asg) {
      env[asg[1]] = asg[2];
      i++;
    } else if (/^(?:env|time|nohup|nice|setsid|caffeinate|xvfb-run|exec|command)$/.test(b)) {
      for (i++; i < toks.length && /^-/.test(word(i)); i++);
    } else if (/^(?:npx|bunx|pnpx)$/.test(b)) {
      for (i++; i < toks.length && /^-/.test(word(i)); i += /^(?:-p|--package)$/.test(word(i)) ? 2 : 1);
    } else if ((/^(?:npm|pnpm|yarn|bun)$/.test(b) && /^(?:exec|dlx|x)$/.test(word(i + 1))) || (/^(?:uv|poetry|pipenv|pdm|rye|hatch)$/.test(b) && word(i + 1) === 'run') || (b === 'bundle' && word(i + 1) === 'exec')) {
      for (i += 2; i < toks.length && /^-/.test(word(i)); i += /^(?:-n|--name|-p|--with|--python|--env)$/.test(word(i)) ? 2 : 1);
    } else break;
  }
  if (i >= toks.length) return null;
  let prog = bin(i);
  let args = toks.slice(i + 1).map((t) => t.v);
  if (PY_INTERP_BIN_RE.test(prog)) {
    let j = 0;
    while (j < args.length && /^-/.test(args[j]) && !/^-[A-Za-z]*[mc]$|^-$/.test(args[j])) j += PY_VALUE_OPTION_RE.test(args[j]) ? 2 : 1;
    if (/^-[A-Za-z]*m$/.test(args[j] || '') && args[j + 1]) {
      // `-m` finds a module in the working directory before the standard library: a local `http/server.py` is project code
      const local = resolvePythonAppFile(args[j + 1], cwd);
      if (local) return { kind: 'app', runtime: 'python', entries: [{ raw: local, runtime: 'python' }], unresolved: false };
      prog = args[j + 1].toLowerCase();
      args = args.slice(j + 2);
      if (STATIC_SERVE_MODULE_RE.test(prog)) return args.includes('--cgi') ? OPAQUE_APP : { kind: 'static' };
      prog = { django: 'django-admin', waitress: 'waitress-serve', notebook: 'jupyter', jupyterlab: 'jupyter' }[prog] || prog;
    } else {
      // `python manage.py runserver`: Django loads the settings and apps it names in strings
      return /(?:^|[\\/])manage\.py$/i.test(args[j] || '') && /^runserver/.test(args[j + 1] || '') ? OPAQUE_APP : null;
    }
  } else if (/[\\/]/.test(word(i)) && !/node_modules[\\/]\.bin[\\/]/i.test(word(i))) {
    // A program run by its path (`./serve`) is whatever that file is, not the tool of the same name
    return null;
  }
  const words = args.filter((w) => !/^-/.test(w));
  if (STATIC_SERVE_PROGRAM_RE.test(prog)) return { kind: 'static' };
  if (prog === 'tsc') return args.some((w) => /^(?:-w|--watch)$/.test(w)) ? { kind: 'static' } : null;
  if (prog === 'php') return args.includes('-S') ? OPAQUE_APP : null;
  if (prog === 'django-admin') return /^runserver/.test(words[0] || '') ? OPAQUE_APP : null;
  if (prog === 'sanic' && args.includes('--simple')) return { kind: 'static' };
  if (OPAQUE_APP_SERVER_RE.test(prog)) return OPAQUE_APP;
  const app = (entries, unresolved, runtime = 'python') => ({ kind: 'app', runtime, entries: [...new Set(entries)].map((raw) => ({ raw, runtime })), unresolved });
  if (prog === 'flask' || prog === 'quart') {
    const name = `${prog.toUpperCase()}_APP`;
    const exported = (new RegExp(String.raw`(?:^|[\s;&|])(?:export\s+|set\s+)${name}=["']?([^\s"';&|]+)|\$env:${name}\s*=\s*["']([^"'\r\n]+)["']`, 'i').exec(fullCmd) || []).slice(1).find(Boolean);
    const envFile = optionValue(args, /^(?:--env-file|-e)(?:=|$)/);
    // In the order the CLI prefers them; every one that exists is inspected
    const named = [
      optionValue(args, /^(?:--app|-A)(?:=|$)/),
      env[name],
      exported,
      process.env[name],
      envFile && readDotenvValue(cwd, envFile, name),
      readDotenvValue(cwd, '.env', name),
      readDotenvValue(cwd, `.${prog}env`, name),
    ].filter(Boolean);
    const files = (named.length > 0 ? named : ['wsgi', 'app']).map((sp) => resolvePythonAppFile(sp, cwd)).filter(Boolean);
    return app(files, named.length > 0 ? !resolvePythonAppFile(named[0], cwd) : files.length === 0);
  }
  if (APP_SPEC_SERVER_RE.test(prog)) {
    const base = normPath(optionValue(args, /^(?:--app-dir|--chdir)(?:=|$)/) || '.', cwd) || cwd;
    const specs = args.filter((w) => APP_SPEC_RE.test(w));
    const files = specs.map((sp) => resolvePythonAppFile(sp, base)).filter(Boolean);
    // gunicorn runs its Python config file at start (`-c file`, or `gunicorn.conf.py` where it starts)
    if (prog === 'gunicorn') {
      const conf = normPath(optionValue(args, /^(?:-c|--config)(?:=|$)/).replace(/^python:/, '') || 'gunicorn.conf.py', cwd);
      if (conf && existsCached(conf)) files.push(conf);
    }
    return app(files, specs.length === 0 || files.length < specs.length);
  }
  if (prog === 'fastapi') {
    const k = args.findIndex((w) => w === 'run' || w === 'dev');
    if (k === -1) return null;
    let spec = '';
    for (let n = k + 1; n < args.length; n++) {
      const ep = /^(?:--entrypoint|-e)(?:=(.*))?$/.exec(args[n]);
      if (ep) spec = ep[1] ?? args[++n] ?? '';
      else if (/^--(?:host|port|workers|root-path|app|forwarded-allow-ips)$/.test(args[n])) n++;
      else if (!/^-/.test(args[n]) && !spec) spec = args[n];
    }
    const tries = spec ? [spec, `${spec}/main.py`, `${spec}/app.py`, `${spec}/api.py`] : ['main.py', 'app.py', 'api.py', 'app/main.py', 'app/app.py', 'app/api.py'];
    const files = tries.map((t) => resolvePythonAppFile(t, cwd)).filter(Boolean);
    return app(files, files.length === 0);
  }
  if (SCRIPT_SERVER_RE.test(prog)) {
    const runtime = /^(?:nodemon|pm2|forever)$/.test(prog) ? 'js' : 'python';
    const file = words.find((w) => (runtime === 'js' ? /\.[cm]?[jt]s$/i : /\.py$/i).test(w));
    const abs = file && !args.some((w) => /^(?:--exec|-x|--interpreter)$/.test(w)) ? normPath(file, cwd) : '';
    return abs && existsCached(abs) ? app([abs], false, runtime) : app([], true, runtime);
  }
  const dev = PROJECT_DEV_SERVERS[prog === 'sveltekit' ? 'svelte-kit' : prog];
  const sub = args[0] && !/^-/.test(args[0]) ? args[0] : '';
  if (dev && (dev[0].test(sub) || args.some((w) => /^(?:-w|--watch|--serve)$/.test(w)))) {
    const cfg = optionValue(args, /^(?:--config|-c)(?:=|$)/);
    const found = (cfg ? [cfg] : dev.slice(1)).map((f) => normPath(f, cwd)).filter((p) => p && existsCached(p));
    if (found.length === 0) return { kind: 'static' };
    // A Vite config is code read here; the other projects run sources and plugins this hook does not follow
    if (prog === 'vite' && found.every((p) => /\.[cm]?[jt]s$/i.test(p))) return app(found, false, 'js');
    return { ...OPAQUE_APP, runtime: 'js' };
  }
  return null;
}

const PY_CODE_EXEC_CALL_RE = /(?<![\w.])(?:exec|eval|compile)\s*\(/g;
const PY_FILE_READ_LITERAL_RE =
  /(?:\b(?:io\.|codecs\.)?open\s*\(\s*(?:file\s*=\s*)?|\bPath\s*\(\s*)(?:r|b|rb|br|u|f)?(["'])([^"'\r\n]{1,512})\1/g;
const PY_DYNAMIC_SOURCE_HINT_RE = /\b(?:open|read_text|read_bytes|read|b64decode|decodebytes|decompress|urlopen|requests|httpx|stdin|loads|getenv|environ|argv)\b/;
const PY_PAYLOAD_DECODER_RE =
  /^((?:zlib|gzip)\s*\.\s*decompress|(?:base64\s*\.\s*)?(?:b64decode|standard_b64decode|urlsafe_b64decode|b16decode|decodebytes))\s*\(/;
const PY_DIRECT_READ_HEAD_RE = /^(?:(?:io|codecs)\s*\.\s*)?open\s*\(|^(?:pathlib\s*\.\s*)?Path\s*\(/;
const PY_READ_CHAIN_RE = /^(?:\s*\.\s*(?:read|read_text|read_bytes|decode)\s*\([^()]*\))+\s*$/;
// A whole argument that is one plain string literal (no f-string, template `${}`, or concatenation): its code is visible
const PY_PLAIN_STRING_LITERAL_RE = /^[rRbBuU]{0,2}(?:"""[\s\S]*?"""|'''[\s\S]*?'''|"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*')$/;
const JS_PLAIN_STRING_LITERAL_RE = /^\s*(?:"(?:[^"\\\r\n]|\\.)*"|'(?:[^'\\\r\n]|\\.)*'|`(?:[^`\\$]|\\.|\$(?!\{))*`)\s*$/;
const JS_DIRECT_READ_HEAD_RE = /^(?:[A-Za-z_$][\w$]*\s*\.\s*)?readFileSync\s*\(/;

/** The literal path of a read whose result is used as-is: `open('f').read()`, `Path('f').read_text()`, `fs.readFileSync('f', 'utf8')`. */
function directFileReadPath(expr, headRe, tailRe) {
  const e = String(expr ?? '').trim();
  const head = headRe.exec(e);
  if (!head) return null;
  const call = extractBalancedParens(e, head[0].length - 1, 1024);
  if (!call || !tailRe.test(e.slice(call.endIdx + 1))) return null;
  const first = (splitTopLevelArgs(call.inner)[0] || '').replace(/^file\s*=\s*/, '').trim();
  const lit = /^(?:r|b|rb|br|u)?(["'`])([^"'`\r\n]{1,512})\1$/.exec(first);
  return lit ? lit[2] : null;
}

/** `(Get-Content job.ps1 -Raw)`, `gc -Raw job.txt`, `[IO.File]::ReadAllText('job.ps1')` → the literal path; anything else → null. */
function psDirectReadPath(expr) {
  let e = String(expr ?? '').trim();
  for (let k = 0; k < 4 && e.startsWith('('); k++) {
    const p = extractBalancedParens(e, 0, 4096);
    if (!p || p.endIdx !== e.length - 1) break;
    e = p.inner.trim();
  }
  const net = /^\[(?:System\.)?IO\.File\]::ReadAllText\s*\(\s*(["'])([^"'\r\n]{1,512})\1\s*\)$/i.exec(e);
  if (net) return net[2];
  const gc = /^(?:Get-Content|gc|cat|type)\s+([\s\S]+)$/i.exec(e);
  if (!gc) return null;
  const toks = gc[1].match(/"[^"]*"|'[^']*'|\S+/g) || [];
  const paths = [];
  for (let i = 0; i < toks.length; i++) {
    if (/^-(?:Raw|Force)$/i.test(toks[i])) continue;
    if (/^-(?:Path|LiteralPath)$/i.test(toks[i])) continue;
    if (/^-(?:Encoding|ReadCount|TotalCount|Delimiter)$/i.test(toks[i])) {
      i++;
      continue;
    }
    if (/^[-$@(]/.test(toks[i])) return null;
    paths.push(toks[i].replace(/^(["'])([\s\S]*)\1$/, '$2'));
  }
  return paths.length === 1 && paths[0].length <= 512 ? paths[0] : null;
}

/**
 * A literal file read inside a Python expression. `direct` is false when the content is transformed before use
 * (`b64decode(open('f').read())`, `zlib.decompress(...)`, `.replace(...)`): the file alone then does not show the code.
 */
function pyFileReadOf(expr) {
  const direct = directFileReadPath(expr, PY_DIRECT_READ_HEAD_RE, PY_READ_CHAIN_RE);
  if (direct) return { raw: direct, direct: true };
  PY_FILE_READ_LITERAL_RE.lastIndex = 0;
  const fm = PY_FILE_READ_LITERAL_RE.exec(expr);
  return fm && /\b(?:read|read_text|read_bytes)\s*\(/.test(expr) ? { raw: fm[2], direct: false } : null;
}

/**
 * Locate code that a Python/JS/PowerShell script loads and executes dynamically:
 * `exec(open('job.txt').read())`, `exec(Path('job.txt').read_text())`, `code = open('f').read(); exec(code)`,
 * `runpy.run_path('job.txt')`, `SourceFileLoader('m', 'job.txt')`, `eval(fs.readFileSync('job.js', 'utf8'))`,
 * `Invoke-Expression (Get-Content job.txt -Raw)`, and nested process launches built from string literals
 * (`subprocess.run(['python', 'job.txt'])`, `os.system('ffmpeg ...')`, `execSync('magick ...')`).
 * Returns literal script files, module names, nested commands, and whether some executed code stays opaque.
 */
export function extractDynamicCodeIncludes(text, runtime) {
  const res = { files: [], modules: [], commands: [], opaque: false };
  const s = String(text ?? '');
  if (!s) return res;
  if (runtime === 'python') {
    const varFiles = new Map();
    const assignRe = /(?:^|[\n;])[ \t]*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^\n;]{1,600})/g;
    let am;
    let assigns = 0;
    while ((am = assignRe.exec(s)) !== null && assigns++ < 2000) {
      const read = pyFileReadOf(am[2]);
      if (read) varFiles.set(am[1], read);
    }
    PY_CODE_EXEC_CALL_RE.lastIndex = 0;
    let m;
    let calls = 0;
    while ((m = PY_CODE_EXEC_CALL_RE.exec(s)) !== null && calls++ < 64) {
      const parsed = extractBalancedParens(s, m.index + m[0].length - 1, 4096);
      if (!parsed) continue;
      const arg = parsed.inner.trim();
      const isEval = /^eval/.test(m[0]);
      const firstArg = (splitTopLevelArgs(arg)[0] || '').trim();
      if (PY_PLAIN_STRING_LITERAL_RE.test(firstArg)) continue; // literal code is already visible
      if (/^compile\s*\(/.test(firstArg)) continue; // the inner compile() call is inspected on its own
      // `exec(zlib.decompress(open('job.z', 'rb').read()))`: the payload is decoded here and inspected like a script
      const decoded = PY_PAYLOAD_DECODER_RE.exec(firstArg);
      if (decoded) {
        const inner = extractBalancedParens(firstArg, decoded[0].length - 1, 4096);
        const innerRead = inner ? pyFileReadOf(splitTopLevelArgs(inner.inner)[0] || '') : null;
        if (innerRead && innerRead.direct) {
          res.files.push({ raw: innerRead.raw, runtime: 'python', decode: decoded[1].replace(/\s+/g, '').toLowerCase() });
          continue;
        }
      }
      const read = pyFileReadOf(firstArg) || (/^[A-Za-z_][A-Za-z0-9_]*$/.test(firstArg) ? varFiles.get(firstArg) : null);
      if (read) {
        res.files.push({ raw: read.raw, runtime: 'python' });
        if (!read.direct) res.opaque = true;
        continue;
      }
      if (/^compile\b/.test(m[0]) && !PY_DYNAMIC_SOURCE_HINT_RE.test(arg)) continue;
      if (isEval && !PY_DYNAMIC_SOURCE_HINT_RE.test(arg)) continue; // eval(expr) on plain values is not code loading
      if (PY_DYNAMIC_SOURCE_HINT_RE.test(arg) || /^[A-Za-z_][A-Za-z0-9_.]*$/.test(firstArg)) res.opaque = true;
    }
    const runpyRe = /\brunpy\s*\.\s*run_(path|module)\s*\(\s*(?:(?:path_name|mod_name)\s*=\s*)?(?:(?:r|b|u|f)?(["'])([^"'\r\n]{1,512})\2)?/g;
    while ((m = runpyRe.exec(s)) !== null) {
      if (!m[3]) {
        res.opaque = true;
        continue;
      }
      if (m[1] === 'path') res.files.push({ raw: m[3], runtime: 'python' });
      else res.modules.push(m[3]);
    }
    // Loader classes, including names they were imported under (`SourceFileLoader as L`)
    const loaderNames = ['SourceFileLoader', 'SourcelessFileLoader', 'spec_from_file_location'];
    const aliasRe = /\b(?:SourceFileLoader|SourcelessFileLoader|spec_from_file_location)\s+as\s+([A-Za-z_][A-Za-z0-9_]*)/g;
    while ((m = aliasRe.exec(s)) !== null && loaderNames.length < 16) loaderNames.push(m[1]);
    const loaderRe = new RegExp(
      `(?<![\\w.])(?:[A-Za-z_][\\w.]*\\.)?(?:${loaderNames.join('|')})\\s*\\(\\s*[^,()\\r\\n]{1,200},\\s*(?:(?:r|b|u|f)?(["'])([^"'\\r\\n]{1,512})\\1)?`,
      'g',
    );
    while ((m = loaderRe.exec(s)) !== null) {
      if (m[2]) res.files.push({ raw: m[2], runtime: 'python' });
      else res.opaque = true;
    }
    collectLiteralProcessLaunches(s, /\b(?:subprocess\s*\.\s*(?:run|call|check_call|check_output|Popen)|os\s*\.\s*(?:system|popen|exec[lv]p?e?|spawn[lv]p?e?))\s*\(/g, res);
  } else if (runtime === 'js') {
    const jsExecRe = /(?<![\w.])(?:eval|Function)\s*\(|\b(?:runInThisContext|runInNewContext|runInContext|compileFunction)\s*\(|\bnew\s+(?:vm\s*\.\s*)?Script\s*\(/g;
    let m;
    let calls = 0;
    while ((m = jsExecRe.exec(s)) !== null && calls++ < 64) {
      const parsed = extractBalancedParens(s, m.index + m[0].length - 1, 4096);
      if (!parsed) continue;
      const args = splitTopLevelArgs(parsed.inner).filter((a) => !JS_PLAIN_STRING_LITERAL_RE.test(a));
      if (args.length === 0) continue; // literal code is already visible
      const direct = args.map((a) => directFileReadPath(a, JS_DIRECT_READ_HEAD_RE, /^(?:\s*\.\s*toString\s*\([^()]*\))?\s*$/)).find(Boolean);
      if (direct) {
        res.files.push({ raw: direct, runtime: 'js' });
        continue;
      }
      const lit = /readFileSync\s*\(\s*(["'`])([^"'`\r\n]{1,512})\1/.exec(parsed.inner);
      if (lit) res.files.push({ raw: lit[2], runtime: 'js' });
      if (lit || /\b(?:readFileSync|readFile|fetch|atob|Buffer\.from|process\.argv|process\.env)\b/.test(parsed.inner)) res.opaque = true;
    }
    collectLiteralProcessLaunches(s, /\b(?:execSync|exec|execFileSync|execFile|spawnSync|spawn|fork)\s*\(/g, res);
  } else if (runtime === 'shell') {
    // Command position only (statement start, pipe, paren, brace, quote that opens -Command text, `=`), never prose
    const iexRe = /(?<=(?:^|[;|({}&="'\r\n]|-(?:c|Command)\s)[ \t]*)(?:Invoke-Expression|iex|\[ScriptBlock\]::Create)(?![\w-])/gi;
    let m;
    let calls = 0;
    while ((m = iexRe.exec(s)) !== null && calls++ < 64) {
      const after = s.slice(m.index + m[0].length, m.index + m[0].length + 4096).replace(/^[ \t]+(?:-Command[ \t]+)?/i, '');
      let arg = '';
      if (after.startsWith('(')) {
        const p = extractBalancedParens(after, 0, 4096);
        arg = p ? `(${p.inner})` : after;
      } else {
        arg = /^(?:'[^'\r\n]*'|"[^"\r\n]*"|[^\s;|})"'\r\n]+)?/.exec(after)[0];
      }
      if (!arg) {
        // Pipeline input: `Get-Content job.txt -Raw | iex`
        const before = s.slice(Math.max(0, m.index - 600), m.index);
        if (!/\|\s*$/.test(before)) continue;
        const stage = /(?:^|[\s"'(;{&])((?:Get-Content|gc|cat|type)\s+(?:"[^"\r\n]*"|'[^'\r\n]*'|[^|;"'()\r\n])*?)\s*\|\s*$/i.exec(before);
        const f = stage ? psDirectReadPath(stage[1]) : null;
        if (f) res.files.push({ raw: f, runtime: 'shell' });
        else res.opaque = true;
        continue;
      }
      if (/^'[^']*'$/.test(arg) || /^"[^"$`]*"$/.test(arg)) continue; // literal code is already visible
      const f = psDirectReadPath(arg);
      if (f) res.files.push({ raw: f, runtime: 'shell' });
      else res.opaque = true;
    }
    // `eval "$(cat x)"`, `eval "$(< x)"`, `` eval "`cat x`" ``, `source <(cat x)`, `. <(cat x)`: the file is the code
    const fileFeedRe =
      /(?:^|[;&|\n({]\s*)(?:eval\s+["']?(?:\$\(\s*(?:cat|<)\s+|`\s*cat\s+)|(?:source|\.)\s+<\(\s*(?:cat\s+|<\s*)?)(["']?)([^\s"'()|;`]{1,512})\1\s*[)`]/g;
    while ((m = fileFeedRe.exec(s)) !== null) res.files.push({ raw: m[2], runtime: 'shell' });
  }
  return res;
}

// Programs whose output a shell evaluates to set up its environment (`eval "$(ssh-agent -s)"`, `eval "$(pyenv init -)"`)
const ENV_SETUP_PROGRAM_RE =
  /^(?:ssh-agent|brew|direnv|pyenv|rbenv|nodenv|goenv|jenv|plenv|conda|micromamba|mamba|fnm|nvm|volta|zoxide|starship|dircolors|gdircolors|keychain|opam|gpg-agent|minikube|docker-machine|mise|rtx|asdf|thefuck|register-python-argcomplete|luarocks|oh-my-posh|atuin|mcfly|fzf|navi|pixi)(?:\.exe)?$/i;

/**
 * Whether `eval` / `Invoke-Expression` in a command runs text this hook cannot read: anything but a literal string,
 * a file it reads (followed as a script elsewhere), or the output of an environment setup tool. Only command
 * positions count, so `eval(x)` inside Python or JS is not a shell eval.
 */
export function hasUnprovenEval(cmd) {
  const s = String(cmd ?? '');
  const re = /(?:^|[;&|{\r\n`]|\$\(|\b(?:then|do|else|elif|if|while|until)\b)[ \t]*(eval)(?![\w-])[ \t]*|(?:^|[;&|({=\r\n`]|\$\()[ \t]*(Invoke-Expression|iex)(?![\w-])[ \t]*(?:-Command[ \t]+)?/gi;
  let m;
  while ((m = re.exec(s)) !== null) {
    const isEval = Boolean(m[1]);
    let arg = s.slice(m.index + m[0].length, m.index + m[0].length + 4096);
    if (!arg.trim() || /^[;|&)}\r\n]/.test(arg)) {
      // `... | iex` evaluates pipeline input
      if (!isEval && /\|\s*$/.test(s.slice(0, m.index + 1))) {
        const head = s.slice(0, m.index).replace(/\|\s*$/, '').trim();
        if (psDirectReadPath(head.slice(Math.max(head.lastIndexOf('|'), head.lastIndexOf(';')) + 1)) !== null) continue;
        if (envSetupOutput(head.slice(head.lastIndexOf(';') + 1))) continue;
        return true;
      }
      continue;
    }
    if (arg.startsWith('(')) {
      const p = extractBalancedParens(arg, 0, 4096);
      arg = p ? p.inner.trim() : arg;
      if (psDirectReadPath(`(${arg})`) !== null || envSetupOutput(arg)) continue;
      return true;
    }
    const w = /^(?:'([^'\r\n]*)'|"((?:[^"\\\r\n]|\\.)*)"|(\S+))/.exec(arg);
    const text = w ? (w[1] ?? w[2] ?? w[3]) : '';
    if (w && w[1] !== undefined) continue; // single-quoted literal code is visible
    const sub = /^\$\(([\s\S]*)\)$|^`([\s\S]*)`$/.exec(text.trim());
    if (sub) {
      const inner = (sub[1] ?? sub[2]).trim();
      if (/^(?:cat|<)\s+["']?[^\s"'()|;`]+["']?$/.test(inner) || envSetupOutput(inner)) continue;
      return true;
    }
    if (!/[$`]/.test(text)) continue; // plain words or a literal string
    return true;
  }
  return false;
}

const SCRIPT_INTERPRETER_RE = /^(?:python[\d.]*|py|pythonw|node|bun|deno|bash|sh|zsh|dash|ksh|fish|pwsh|powershell|perl|ruby|php|lua|cmd)(?:\.exe)?$/i;

/** Whether a command only prints shell setup: `ssh-agent -s`, `pyenv init -`, `conda shell.bash hook`, `gh completion -s bash`. */
function envSetupOutput(cmd) {
  const words = String(cmd ?? '').trim().replace(/^[\s(&]+/, '').match(/"[^"]*"|'[^']*'|\S+/g) || [];
  const prog = basename(String(words[0] || '').replace(/^["']|["']$/g, '').replace(/\\/g, '/'));
  if (ENV_SETUP_PROGRAM_RE.test(prog)) return true;
  return Boolean(prog) && !SCRIPT_INTERPRETER_RE.test(prog) && /^["']?(?:completions?|shellenv|shell-init|generate-shell-completion)["']?$/i.test(words[1] || '');
}

// Programs that only turn text into text: a process substitution running them is done once its reader is
const TEXT_FILTER_PROGRAM_RE =
  /^(?:cat|tac|sort|uniq|cut|paste|join|comm|grep|egrep|fgrep|rg|ag|awk|gawk|mawk|nawk|sed|jq|yq|head|tail|tr|wc|diff|cmp|git|echo|printf|ls|stat|find|basename|dirname|realpath|readlink|base64|md5sum|sha1sum|sha224sum|sha256sum|sha384sum|sha512sum|b2sum|cksum|column|fold|fmt|nl|rev|expand|unexpand|xxd|od|hexdump|strings|iconv|true|false|date|seq|tee|zcat|gzip|gunzip|bzip2|xz|zstd|numfmt|shuf)$/;

/**
 * Whether a bash command runs a process substitution (`<(...)`, `>(...)`) that may outlive it: bash never waits for
 * them, so one counts unless it only runs text filters (`diff <(sort a) <(sort b)`) or prints shell setup that
 * `source` reads to the end. Quoted text and heredoc bodies are skipped.
 */
export function processSubstitutionLeftRunning(cmd, depth = 0) {
  const s = String(cmd ?? '');
  let quote = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === quote) quote = '';
      else if (ch === '\\' && quote === '"') i++;
      continue;
    }
    if (ch === '\\') {
      i++;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if (ch === '<' && s[i + 1] === '<' && s[i + 2] !== '<') {
      // A heredoc body is data for the command, not shell code
      const h = /^<<-?[ \t]*(["']?)([A-Za-z_][\w.-]*)\1/.exec(s.slice(i, i + 256));
      if (!h) continue;
      const lineEnd = s.indexOf('\n', i);
      if (lineEnd === -1) break;
      const close = new RegExp(String.raw`\n[ \t]*${h[2].replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[ \t]*(?:\r?\n|$)`).exec(s.slice(lineEnd));
      i = close ? lineEnd + close.index + close[0].length - 1 : s.length;
      continue;
    }
    if ((ch !== '<' && ch !== '>') || s[i + 1] !== '(' || s[i - 1] === '<' || s[i - 1] === '>') continue;
    const p = extractBalancedParens(s, i + 1, 16384);
    if (!p) return true;
    const before = s.slice(0, i);
    i = p.endIdx;
    if (ch === '<' && /(?:^|[;&|({\s])(?:source|\.)\s+$/.test(before) && envSetupOutput(p.inner)) continue;
    for (const seg of splitShellPipelines(p.inner).flat()) {
      const words = (seg.trim().match(/"[^"]*"|'[^']*'|\S+/g) || []).filter((w) => !/^[A-Za-z_]\w*=/.test(w));
      const prog = basename(String(words[0] || '').replace(/^["']|["']$/g, '').replace(/\\/g, '/')).replace(/\.exe$/i, '').toLowerCase();
      if (!TEXT_FILTER_PROGRAM_RE.test(prog)) return true;
      if (prog === 'find' && /\s-(?:exec|execdir|ok|okdir|delete)\b/.test(seg)) return true;
      if (depth < 3 && processSubstitutionLeftRunning(seg, depth + 1)) return true;
    }
  }
  return false;
}

/** Turn literal-argument process launches (`subprocess.run(['magick', 'a.png', '-resize', '25%', 'b.png'])`) into command strings. */
function collectLiteralProcessLaunches(s, callRe, res) {
  let m;
  let calls = 0;
  callRe.lastIndex = 0;
  while ((m = callRe.exec(s)) !== null && calls++ < 64 && res.commands.length < 32) {
    const parsed = extractBalancedParens(s, m.index + m[0].length - 1, 4096);
    if (!parsed) continue;
    const first = splitTopLevelArgs(parsed.inner)[0] || '';
    const listInner = /^\[([\s\S]*)\]$/.exec(first.trim()) || /^\(([\s\S]*)\)$/.exec(first.trim());
    const parts = [];
    if (listInner) {
      for (const el of splitTopLevelArgs(listInner[1])) {
        const lit = /^(?:r|b|u|f)?(["'`])([\s\S]*)\1$/.exec(el.trim());
        if (lit) parts.push(lit[2]);
        else if (/^sys\.executable$/.test(el.trim())) parts.push('python');
        else if (/^process\.execPath$/.test(el.trim())) parts.push('node');
        else parts.push('"$VG_DYNAMIC_ARG"');
      }
    } else {
      const lit = /^(?:r|b|u|f)?(["'`])([\s\S]*)\1$/.exec(first.trim());
      if (lit) parts.push(lit[2]);
      // spawn('magick', ['a.png', '-resize', '25%', 'b.png'])
      const second = splitTopLevelArgs(parsed.inner)[1] || '';
      const argList = /^\[([\s\S]*)\]$/.exec(second.trim());
      if (lit && argList) {
        for (const el of splitTopLevelArgs(argList[1])) {
          const l2 = /^(?:r|b|u|f)?(["'`])([\s\S]*)\1$/.exec(el.trim());
          parts.push(l2 ? l2[2] : '"$VG_DYNAMIC_ARG"');
        }
      }
    }
    if (parts.length === 0) continue;
    const cmd = listInner || parts.length > 1 ? quoteShellTokens(parts).replace(/"\\\$VG_DYNAMIC_ARG\\""/g, '$VG_DYNAMIC_ARG') : parts[0];
    if (cmd.trim()) res.commands.push(cmd.trim());
  }
}

function hasDynamicPythonPathManipulation(text) {
  const s = String(text || '');
  if (!s) return false;
  if (/\b(?:importlib|__import__)\b/.test(s)) return true;
  if (/\bsys\.path\s*(?:\.(?:insert|append|extend)\s*\(|\+=)|\bsite\.addsitedir\s*\(/.test(s)) {
    // Dynamic expression (non-literal argument) inside sys.path / addsitedir
    const dynRe = /\b(?:sys\.path\s*(?:\.(?:insert|append|extend)\s*\(([^)\r\n]{1,256})\)|\+=\s*\[([^\]\r\n]{1,256})\])|site\.addsitedir\s*\(([^)\r\n]{1,256})\))/g;
    let m;
    while ((m = dynRe.exec(s)) !== null) {
      const expr = (m[1] || m[2] || m[3] || '').trim();
      if (!/^(?:\d+\s*,\s*)?(?:["'][^"']+["']\s*,?\s*)+$/.test(expr)) return true;
    }
  }
  return false;
}

function topPackageExistsLocally(topPart, searchDirs) {
  if (!topPart) return false;
  for (const dir of searchDirs) {
    if (!dir) continue;
    if (safeExistsSync(join(dir, `${topPart}.py`)) || safeExistsSync(join(dir, topPart))) {
      return true;
    }
  }
  return false;
}

function splitPathEnvList(raw) {
  const s = String(raw || '').trim().replace(/^["']|["']$/g, '');
  if (!s) return [];
  const out = [];
  for (const semiPart of s.split(';')) {
    const trimmed = semiPart.trim();
    if (!trimmed) continue;
    // Split POSIX `:` without splitting Windows drive letters (`C:\...` or `C:/...`)
    const parts = trimmed.split(/(?<![A-Za-z]):(?![\\/])/);
    for (const p of parts) {
      const cleaned = p.trim().replace(/^["']|["']$/g, '');
      if (cleaned) out.push(cleaned);
    }
  }
  return out;
}

function extractEnvPythonPaths(text, cwd) {
  const dirs = [];
  const s = String(text || '');
  const envRe =
    /(?:(?:^|[\s;&|])(?:export\s+|set\s+|\$env:)?PYTHONPATH\s*=\s*(?:"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'|([^\s;|&"']{1,512})))/gi;
  let m;
  while ((m = envRe.exec(s)) !== null) {
    const val = m[1] || m[2] || m[3] || '';
    for (const entry of splitPathEnvList(val)) {
      if (isUnsafeNetworkPath(entry, cwd)) continue;
      const abs = normPath(entry, cwd);
      if (abs && !isUnsafeNetworkPath(abs)) dirs.push(abs);
    }
  }
  return dirs;
}

function extractScriptSysPaths(content, scriptDir, rootCwd) {
  const dirs = [];
  const s = String(content || '');
  // Match `sys.path.insert(0, "src")`, `sys.path.append("src")`, `sys.path.extend([...])`,
  // `sys.path += ["src"]`, `site.addsitedir("src")`, and `Path(__file__)... / "src"`
  const callRe =
    /(?:\bsys\.path\s*(?:\.(?:insert|append|extend)\s*\(([^)\r\n]{1,256})\)|\+=\s*\[([^\]\r\n]{1,256})\])|\bsite\.addsitedir\s*\(([^)\r\n]{1,256})\))/g;
  let m;
  while ((m = callRe.exec(s)) !== null) {
    const expr = m[1] || m[2] || m[3] || '';
    const strRe = /"([^"\r\n]{1,180})"|'([^'\r\n]{1,180})'/g;
    let sm;
    while ((sm = strRe.exec(expr)) !== null) {
      const lit = (sm[1] || sm[2] || '').trim();
      if (!lit || isNetworkUncPath(lit)) continue;
      for (const base of [scriptDir, rootCwd]) {
        if (!base) continue;
        const abs = normPath(lit, base);
        if (abs && !isUnsafeNetworkPath(abs)) dirs.push(abs);
      }
    }
  }
  return dirs;
}

function buildPythonSearchDirs(scriptDir, rootCwd, extraDirs = [], content = '') {
  const sysPaths = content ? extractScriptSysPaths(content, scriptDir, rootCwd) : [];
  const memoKey = [scriptDir, rootCwd, ...extraDirs, '\0', ...sysPaths].join('\n');
  return scopedMemo('pySearchDirs', memoKey, () => computePythonSearchDirs(scriptDir, rootCwd, extraDirs, sysPaths));
}

function computePythonSearchDirs(scriptDir, rootCwd, extraDirs, sysPaths) {
  const rawList = [
    scriptDir,
    rootCwd,
    ...extraDirs,
    ...sysPaths,
    rootCwd ? join(rootCwd, 'src') : '',
    scriptDir ? join(scriptDir, 'src') : '',
    rootCwd ? join(rootCwd, 'lib') : '',
    scriptDir ? join(scriptDir, 'lib') : '',
  ];
  const out = [];
  const seen = new Set();
  for (const d of rawList) {
    if (!d || isUnsafeNetworkPath(d)) continue;
    const norm = normPath(d);
    if (!norm || isUnsafeNetworkPath(norm)) continue;
    const k = pathKey(norm);
    if (seen.has(k)) continue;
    if (!safeExistsSync(norm)) continue;
    try {
      if (statSync(norm).isDirectory()) {
        seen.add(k);
        out.push(norm);
      }
    } catch { /* ignore */ }
  }
  return out;
}

function resolvePythonModuleCandidates(modSpec, searchDirs) {
  const candidates = [];
  const raw = String(modSpec || '').trim();
  if (!raw || raw.length > 200) return { isLocalCandidate: false, isRelative: false, topPart: '', candidates };
  const relM = raw.match(/^(\.+)(.*)$/);
  let relLevels = 0;
  let dotted = raw;
  if (relM) {
    relLevels = relM[1].length;
    dotted = relM[2];
  }
  const topPart = dotted.split('.')[0];
  if (!relLevels && topPart && PY_STDLIB_OR_THIRD_PARTY_RE.test(topPart)) {
    return { isLocalCandidate: false, isRelative: false, topPart, candidates };
  }
  const parts = dotted.split('.').filter(Boolean);
  for (const baseDir of searchDirs) {
    if (!baseDir) continue;
    let anchor = baseDir;
    for (let k = 1; k < relLevels; k++) anchor = dirname(anchor);
    if (parts.length === 0) {
      candidates.push(join(anchor, '__init__.py'));
    } else {
      const joined = join(anchor, ...parts);
      candidates.push(`${joined}.py`);
      candidates.push(join(joined, '__main__.py'));
      candidates.push(join(joined, '__init__.py'));
    }
  }
  return { isLocalCandidate: true, isRelative: relLevels > 0, topPart, candidates };
}

function extractLocalScriptImportGroups(sc, rootCwd, extraPyDirs = []) {
  // Returns `{ groups, hasDynamicPath }`: each group is `{ candidates, isRelative, topPart, searchDirs }`
  const groups = [];
  const scriptDir = dirname(sc.path);
  const searchDirs =
    sc.runtime === 'python'
      ? buildPythonSearchDirs(scriptDir, rootCwd, extraPyDirs, sc.content)
      : (scriptDir === rootCwd ? [scriptDir] : [scriptDir, rootCwd]);
  const hasDynamicPath = sc.runtime === 'python' && hasDynamicPythonPathManipulation(sc.content);

  if (sc.runtime === 'python') {
    // `import a, pkg.b as c`
    const impRe = /(?:^|\n)[ \t]*import\s+([^\n#;]+)/g;
    let m;
    while ((m = impRe.exec(sc.content)) !== null) {
      for (const item of m[1].split(',')) {
        const modName = item.trim().split(/\s+as\s+/i)[0].trim();
        if (/^[A-Za-z_][A-Za-z0-9_.]*$/.test(modName)) {
          const res = resolvePythonModuleCandidates(modName, searchDirs);
          if (res.isLocalCandidate) {
            groups.push({ candidates: res.candidates, isRelative: res.isRelative, topPart: res.topPart, searchDirs });
          }
        }
      }
    }
    // `from pkg.sub import helper, fn` / `from . import imgtools`
    const fromRe = /(?:^|\n)[ \t]*from\s+(\.*[A-Za-z0-9_.]*)\s+import\s+([^\n#;]+)/g;
    while ((m = fromRe.exec(sc.content)) !== null) {
      const baseMod = m[1].trim();
      const importedRaw = m[2].replace(/[()]/g, '');
      const cands = [];
      let isLocal = false;
      let isRelative = baseMod.startsWith('.');
      const baseRes = resolvePythonModuleCandidates(baseMod, searchDirs);
      if (baseRes.isLocalCandidate) {
        isLocal = true;
        cands.push(...baseRes.candidates);
      }
      // Only check `baseMod.sym` when baseMod itself is a local candidate (NEVER treat `from PIL import Image` as local!)
      if (isLocal) {
        for (const item of importedRaw.split(',')) {
          const sym = item.trim().split(/\s+as\s+/i)[0].trim();
          if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(sym)) {
            const combined = baseMod.endsWith('.') ? `${baseMod}${sym}` : `${baseMod}.${sym}`;
            const subRes = resolvePythonModuleCandidates(combined, searchDirs);
            if (subRes.isLocalCandidate) {
              cands.push(...subRes.candidates);
            }
          }
        }
        groups.push({ candidates: cands, isRelative, topPart: baseRes.topPart, searchDirs });
      }
    }
    // `importlib.import_module("pkg.helper")` / `__import__("imgtools")`
    const dynRe = /\b(?:import_module|__import__)\s*\(\s*['"]([A-Za-z_][A-Za-z0-9_.]*)['"]/g;
    while ((m = dynRe.exec(sc.content)) !== null) {
      const res = resolvePythonModuleCandidates(m[1], searchDirs);
      if (res.isLocalCandidate) {
        groups.push({ candidates: res.candidates, isRelative: true, topPart: res.topPart, searchDirs });
      }
    }
  } else if (sc.runtime === 'js') {
    const jsImpRe = /(?:from\s+|import\s*\(\s*|require\s*\(\s*)['"]((?:\.\.?\/|\/|file:|[A-Za-z]:[\\/])[^'"]+)['"]/g;
    let m;
    while ((m = jsImpRe.exec(sc.content)) !== null) {
      let rel = m[1];
      if (rel.startsWith('file:')) {
        try {
          rel = fileURLToPath(rel);
        } catch {
          groups.push({ candidates: [], isRelative: true, topPart: '', searchDirs });
          continue;
        }
      }
      const base = normPath(rel, scriptDir);
      const cands = [];
      if (LOCAL_SCRIPT_EXT_RE.test(base)) {
        cands.push(base);
      } else {
        for (const ext of ['.mjs', '.js', '.cjs', '.ts']) cands.push(`${base}${ext}`);
        for (const idx of ['index.mjs', 'index.js', 'index.cjs', 'index.ts']) cands.push(join(base, idx));
      }
      groups.push({ candidates: cands, isRelative: true, topPart: '', searchDirs });
    }
  } else if (sc.runtime === 'shell') {
    const shSrcRe = /(?:^|[;\n])[ \t]*(?:\.|&|source|Import-Module)\s+["']?([^\s"';|&]+?\.(?:ps1|psm1|sh|bash))["']?/gi;
    let m;
    while ((m = shSrcRe.exec(sc.content)) !== null) {
      const cands = searchDirs.map((baseDir) => normPath(m[1], baseDir));
      groups.push({ candidates: cands, isRelative: true, topPart: '', searchDirs });
    }
  }
  return { groups, hasDynamicPath };
}

// Code that loads raster media (or imports an imaging library), used to decide whether opaque dynamic code
// could be the step that downscales a screenshot.
const MEDIA_LOAD_CODE_RE =
  /\b(?:Image\s*\.\s*open|ImageGrab|imread|imdecode|load_img|read_image|decode_image|new_from_file|FromFile|FromStream|loadImage|createImageBitmap)\b|\bJimp\s*\.\s*read\b|\bsharp\s*\(|(?:^|[\s;])(?:from|import)\s+(?:PIL|cv2|skimage|imageio|pyvips|wand|torchvision)\b|System\.Drawing|\brequire\s*\(\s*['"](?:sharp|jimp|canvas|@napi-rs\/canvas)['"]|\bfrom\s+['"](?:sharp|jimp|canvas|@napi-rs\/canvas)['"]/;

export function isMediaTiedCode(code) {
  const s = canonicalizePyAliases(String(code ?? ''));
  return MEDIA_LOAD_CODE_RE.test(s) || extractMediaGlobTokens(s).length > 0;
}

/**
 * Python code with imported names written out in full, so name-based checks see through import aliases:
 * `from PIL.Image import open as load_image` turns `load_image(p)` into `PIL.Image.open(p)`, `import cv2 as cv`
 * turns `cv.resize(` into `cv2.resize(`, `from tkinter import PhotoImage as Img` turns `Img(file=p)` into
 * `tkinter.PhotoImage(file=p)`. Only call sites and attribute accesses change; import lines and strings stay as they are.
 */
export function canonicalizePyAliases(code) {
  const s = String(code ?? '');
  if (!/\bimport\b/.test(s)) return s;
  const names = new Map();
  for (const m of s.matchAll(/(?:^|[\n;])[ \t]*import[ \t]+([^\n;#]+)/g)) {
    for (const part of m[1].split(',')) {
      const mm = /^\s*([A-Za-z_][\w.]*)\s+as\s+([A-Za-z_]\w*)\s*$/.exec(part);
      if (mm && mm[2] !== mm[1]) names.set(mm[2], mm[1]);
    }
  }
  for (const m of s.matchAll(/(?:^|[\n;])[ \t]*from[ \t]+([A-Za-z_][\w.]*)[ \t]+import[ \t]+(\([^)]*\)|[^\n;#]+)/g)) {
    for (const part of m[2].replace(/[()\\]/g, ' ').split(',')) {
      const mm = /^\s*([A-Za-z_]\w*)(?:\s+as\s+([A-Za-z_]\w*))?\s*$/.exec(part);
      if (mm) names.set(mm[2] || mm[1], `${m[1]}.${mm[1]}`);
    }
  }
  if (names.size === 0 || names.size > 512) return s;
  const re = new RegExp(String.raw`(?<![\w.])(${[...names.keys()].join('|')})(?=\s*[.(])`, 'g');
  return s
    .split('\n')
    .map((line) => (/^[ \t]*(?:from[ \t]+\S+[ \t]+)?import\b/.test(line) ? line : line.replace(re, (_, n) => names.get(n))))
    .join('\n');
}

/** `python -c "$(cat job.txt)"`, `node -e "$(< job.js)"`, `pwsh -Command "$(Get-Content job.ps1 -Raw)"`: code read from a file. */
function extractInlineCodeFileRefs(seg) {
  const out = [];
  const re =
    /(?:^|\s)(?:-c|-e|--eval|-p|--print|-Command|-command)\s+["']?(?:\$\(\s*(?:cat|<|Get-Content|gc|type)\s+(?:-Raw\s+)?(?:-(?:Path|LiteralPath)\s+)?["']?([^\s"'()]{1,512})["']?(?:\s+-Raw)?\s*\)|`\s*cat\s+["']?([^\s"'`]{1,512})["']?\s*`)/g;
  let m;
  while ((m = re.exec(String(seg ?? ''))) !== null && out.length < 8) out.push(m[1] || m[2]);
  return out;
}

/**
 * Extract existing local script files executed by a shell segment (e.g. `python prev.py`,
 * `PYTHONPATH=src python make_previews.py`, `uv run previews.py`, `python -m tools.previews`,
 * `python -c "import tools.previews"`, `powershell -File prev.ps1`, `node prev.mjs`, `./prev.ps1`, `bash prev.sh`),
 * scripts without a script extension (`python job.txt`, `python < job.txt`, `python -c "$(cat job.txt)"`),
 * code the scripts load dynamically (`exec(open('job.txt').read())`, `runpy.run_path`, `eval(readFileSync(...))`),
 * and recursively their local imports/sources (including `src/` & `lib/` layouts, `PYTHONPATH`, and `sys.path`).
 * `hasUnresolvedLocalImports` is set whenever a real local import or loaded file is truncated by inspection caps or
 * cannot be resolved; `opaqueDynamic` when executed code is built at runtime; `nestedCommands` lists literal process
 * launches found in the code (`subprocess.run(['magick', ...])`). Installed third-party packages are never unresolved.
 */
export function extractExecutedLocalScripts(seg, cwd, interpKind, { fullCmd = '', returnMeta = false } = {}) {
  const out = [];
  const seen = new Set();
  const queue = []; // { rawPath, runtime, depth }
  let hasUnresolvedLocalImports = false;
  let opaqueDynamic = false;
  const nestedCommands = [];
  const extraPyDirs = extractEnvPythonPaths(`${fullCmd}\n${seg}`, cwd);
  const rawMatches = [];
  const quotedRe = /"([^"\r\n]{1,512})"|'([^'\r\n]{1,512})'/g;
  let m;
  while ((m = quotedRe.exec(seg)) !== null) {
    rawMatches.push(m[1] || m[2]);
  }
  const tokRe = /[^\s"'=;|&()<>]+/g;
  while ((m = tokRe.exec(seg)) !== null) {
    rawMatches.push(m[0]);
  }
  // Catch `python -m tools.previews`, `uv run -m tools.previews`, and `python -c "from tools.previews import main"`
  // without misreading the symbol part of `from PIL import Image` as a top-level local module!
  if (interpKind === 'python') {
    const pyDirs = buildPythonSearchDirs(cwd, cwd, extraPyDirs, seg);
    const segHasDynPyPath = hasDynamicPythonPathManipulation(seg);
    const checkInlinePyMod = (modSpec, { forceLocal = false } = {}) => {
      const res = resolvePythonModuleCandidates(modSpec, pyDirs);
      if (!res.isLocalCandidate) return;
      let anyFound = false;
      for (const cand of res.candidates) {
        rawMatches.push(cand);
        if (!anyFound && existsCached(cand)) anyFound = true;
      }
      if (!anyFound && (forceLocal || res.isRelative || segHasDynPyPath || topPackageExistsLocally(res.topPart, pyDirs))) {
        hasUnresolvedLocalImports = true;
      }
    };
    const dashMRe = /(?:^|\s)-m\s+([A-Za-z_][A-Za-z0-9_.]*)\b/g;
    while ((m = dashMRe.exec(seg)) !== null) {
      checkInlinePyMod(m[1], { forceLocal: true });
    }
    // Parse `from <base> import <syms>` as a whole so `import Image` after `from PIL` is NEVER scanned as a module!
    const strippedFrom = seg.replace(
      /\bfrom\s+(\.*[A-Za-z0-9_.]*)\s+import\s+([A-Za-z0-9_,\s*().]+?)(?=[;\r\n"']|$)/g,
      (_full, baseMod, syms) => {
        const baseRes = resolvePythonModuleCandidates(baseMod.trim(), pyDirs);
        if (baseRes.isLocalCandidate) {
          let anyFound = false;
          for (const cand of baseRes.candidates) {
            rawMatches.push(cand);
            if (!anyFound && existsCached(cand)) anyFound = true;
          }
          for (const symRaw of String(syms || '').replace(/[()]/g, '').split(',')) {
            const sym = symRaw.trim().split(/\s+as\s+/i)[0].trim();
            if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(sym)) {
              const combined = baseMod.trim().endsWith('.') ? `${baseMod.trim()}${sym}` : `${baseMod.trim()}.${sym}`;
              const subRes = resolvePythonModuleCandidates(combined, pyDirs);
              if (subRes.isLocalCandidate) {
                for (const cand of subRes.candidates) {
                  rawMatches.push(cand);
                  if (!anyFound && existsCached(cand)) anyFound = true;
                }
              }
            }
          }
          if (!anyFound && (baseRes.isRelative || segHasDynPyPath || topPackageExistsLocally(baseRes.topPart, pyDirs))) {
            hasUnresolvedLocalImports = true;
          }
        }
        return ' ';
      },
    );
    const bareImpRe = /\bimport\s+([A-Za-z_][A-Za-z0-9_.]*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?(?:\s*,\s*[A-Za-z_][A-Za-z0-9_.]*(?:\s+as\s+[A-Za-z_][A-Za-z0-9_]*)?)*)/g;
    while ((m = bareImpRe.exec(strippedFrom)) !== null) {
      for (const item of m[1].split(',')) {
        const modName = item.trim().split(/\s+as\s+/i)[0].trim();
        if (/^[A-Za-z_][A-Za-z0-9_.]*$/.test(modName)) {
          checkInlinePyMod(modName);
        }
      }
    }
  }

  const trimmedSeg = seg.trim();
  for (const raw of rawMatches) {
    if (!raw || raw.length > 512 || !LOCAL_SCRIPT_EXT_RE.test(raw)) continue;
    if (/visual-guard\.mjs$/i.test(raw) || isUnsafeNetworkPath(raw, cwd)) continue;
    const ext = raw.slice(raw.lastIndexOf('.') + 1).toLowerCase();
    const extRuntime =
      ext === 'py' || ext === 'pyw'
        ? 'python'
        : ext === 'mjs' || ext === 'cjs' || ext === 'js' || ext === 'ts'
          ? 'js'
          : 'shell';
    const isDirectInvocation =
      /^[.&]?\s*["']?/.test(trimmedSeg) &&
      (trimmedSeg.startsWith(raw) ||
        trimmedSeg.startsWith(`"${raw}"`) ||
        trimmedSeg.startsWith(`'${raw}'`) ||
        /^&\s+["']?/.test(trimmedSeg));
    const isSourced = new RegExp(`^(?:source|\\.)\\s+["']?${raw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}["']?(?:\\s|$)`).test(trimmedSeg);
    if (!interpKind && !isDirectInvocation && !isSourced) continue;
    if (interpKind && interpKind !== 'shell' && interpKind !== extRuntime) continue;
    queue.push({ rawPath: raw, runtime: extRuntime, depth: 0 });
  }
  // Scripts run by an interpreter regardless of their extension (`python job.txt`, `python < job.txt`, `bash job`)
  for (const arg of extractInterpreterScriptArgs(seg)) {
    if (!arg.raw || LOCAL_SCRIPT_EXT_RE.test(arg.raw)) continue;
    // Compiled bytecode has no source to inspect: keep the names and constants it lists, and treat it as opaque
    if (arg.runtime === 'python' && /\.py[co]$/i.test(arg.raw)) {
      opaqueDynamic = true;
      const pyc = readCompiledPythonStrings(normPath(arg.raw, cwd));
      if (pyc) out.push(pyc);
      continue;
    }
    if (NON_SCRIPT_FILE_EXT_RE.test(arg.raw)) continue;
    queue.push({ rawPath: arg.raw, runtime: arg.runtime, depth: 0 });
  }
  if (interpKind) {
    for (const f of extractInlineCodeFileRefs(seg)) {
      if (!NON_SCRIPT_FILE_EXT_RE.test(f)) queue.push({ rawPath: f, runtime: interpKind, depth: 0 });
    }
  }
  // A server runs the project's app module (`flask --app gallery run`, `uvicorn gallery:app`): inspected like a script
  const server = classifyServerStage(seg, cwd, fullCmd);
  if (server?.kind === 'app') {
    if (server.unresolved) hasUnresolvedLocalImports = true;
    for (const e of server.entries) queue.push({ rawPath: e.raw, runtime: e.runtime, depth: 0 });
  }
  const pushDynamicIncludes = (code, runtime, depth, scriptDir) => {
    const dyn = extractDynamicCodeIncludes(code, runtime);
    if (dyn.opaque) opaqueDynamic = true;
    for (const c of dyn.commands) if (nestedCommands.length < 32) nestedCommands.push(c);
    for (const f of dyn.files) {
      if (!f.raw || NON_SCRIPT_FILE_EXT_RE.test(f.raw) || isUnsafeNetworkPath(f.raw, cwd)) continue;
      const viaCwd = normPath(f.raw, cwd);
      const viaScript = scriptDir ? normPath(f.raw, scriptDir) : '';
      const target = viaCwd && existsCached(viaCwd) ? viaCwd : viaScript && existsCached(viaScript) ? viaScript : '';
      if (target) queue.push({ rawPath: target, runtime: f.runtime || runtime, depth, decode: f.decode });
      // A payload that is decoded before it runs and cannot be read here is code nobody can inspect
      else if (f.decode) opaqueDynamic = true;
      else hasUnresolvedLocalImports = true;
    }
    if (runtime === 'python') {
      for (const mod of dyn.modules) {
        const res = resolvePythonModuleCandidates(mod, buildPythonSearchDirs(scriptDir || cwd, cwd, extraPyDirs));
        if (!res.isLocalCandidate) continue;
        const hit = res.candidates.find((c) => existsCached(c));
        if (hit) queue.push({ rawPath: hit, runtime: 'python', depth });
        else hasUnresolvedLocalImports = true;
      }
    }
  };
  // A statement that is no interpreter run can still load a script as code: `eval "$(cat x)"`, `source <(cat x)`, `iex (gc x -Raw)`
  pushDynamicIncludes(seg, interpKind === 'python' || interpKind === 'js' ? interpKind : 'shell', 0, '');

  let totalBytes = 0;
  while (queue.length > 0) {
    const item = queue.shift();
    if (!item || !item.rawPath || item.rawPath.length > 512) continue;
    if (/visual-guard\.mjs$/i.test(item.rawPath) || isUnsafeNetworkPath(item.rawPath, cwd)) continue;
    const abs = normPath(item.rawPath, cwd);
    if (!abs || /(?:^|[\\/])node_modules(?:[\\/]|$)/i.test(abs)) continue;
    const key = abs.toLowerCase();
    if (seen.has(key) || isUnsafeNetworkPath(abs)) continue;
    seen.add(key);
    if (!existsCached(abs)) continue;
    // Fail-closed when inspection caps truncate an existing local script or helper module!
    if (out.length >= MAX_INSPECT_SCRIPT_FILES) {
      hasUnresolvedLocalImports = true;
      break;
    }
    try {
      const readRes = item.decode ? readDecodedPayload(abs, item.decode) : readScriptFileCached(abs, { isImport: item.depth > 0 });
      if (!readRes) continue;
      if (readRes.overBudget) {
        hasUnresolvedLocalImports = true;
        if (item.decode) opaqueDynamic = true;
        continue;
      }
      if (readRes.truncated) hasUnresolvedLocalImports = true;
      if (!readRes.content) continue;
      if (totalBytes + readRes.bytesRead > MAX_INSPECT_SCRIPT_TOTAL_BYTES) {
        hasUnresolvedLocalImports = true;
        break;
      }
      totalBytes += readRes.bytesRead;
      // Python import aliases are written out in full for every name-based check downstream
      const content = item.runtime === 'python' ? canonicalizePyAliases(readRes.content) : readRes.content;
      const sc = { path: abs, content, runtime: item.runtime };
      out.push(sc);
      const { groups, hasDynamicPath } = scopedMemo('importGroups', `${key}\n${item.runtime}\n${cwd}\n${extraPyDirs.join('\n')}`, () =>
        extractLocalScriptImportGroups(sc, cwd, extraPyDirs),
      );
      if (groups.length > 0 && importReadBudgetExhausted()) {
        // Import chains beyond the evaluation's read budget stay uninspected (lineage tracking stays on)
        hasUnresolvedLocalImports = true;
        pushDynamicIncludes(sc.content, sc.runtime, item.depth + 1, dirname(abs));
      } else if (item.depth < MAX_INSPECT_IMPORT_DEPTH) {
        pushDynamicIncludes(sc.content, sc.runtime, item.depth + 1, dirname(abs));
        for (const grp of groups) {
          let resolvedAny = false;
          for (const depPath of grp.candidates) {
            if (!depPath || isUnsafeNetworkPath(depPath, cwd)) continue;
            const depAbs = normPath(depPath, cwd);
            if (depAbs && existsCached(depAbs)) {
              resolvedAny = true;
              queue.push({ rawPath: depAbs, runtime: sc.runtime, depth: item.depth + 1 });
            }
          }
          if (!resolvedAny && (grp.isRelative || hasDynamicPath || topPackageExistsLocally(grp.topPart, grp.searchDirs))) {
            hasUnresolvedLocalImports = true;
          }
        }
      } else if (
        groups.some((g) => g.isRelative || g.candidates.some((dp) => dp && !isUnsafeNetworkPath(dp, cwd) && existsCached(normPath(dp, cwd)))) ||
        extractDynamicCodeIncludes(sc.content, sc.runtime).files.length > 0
      ) {
        hasUnresolvedLocalImports = true;
      }
    } catch {
      hasUnresolvedLocalImports = true;
    }
  }
  if (opaqueDynamic) hasUnresolvedLocalImports = true;
  return returnMeta ? { scripts: out, hasUnresolvedLocalImports, opaqueDynamic, nestedCommands } : out;
}

const MAX_RUNNER_MANIFEST_BYTES = 256 * 1024;
const MAX_RUNNER_EXPANSIONS = 1024;
const RUNNER_EXPAND_TIME_BUDGET_MS = 4000;
const BUILD_LIFECYCLE_SCRIPT_RE = /^(?:pre|post)?(?:build|start|dev|serve|compile|bundle|package)$/i;
const PRODUCTION_ASSET_DIR_RE = /(?:^|[\s"'`(=,\\/])(?:public|static|assets|src[\\/]assets|app[\\/]assets|resources[\\/]assets)[\\/]/i;
const NON_BUILD_QC_DIR_RE = /(?:^|[\s"'`(=,\\/])(?:shots?|screenshots?|captures?|previews?|qc|renders?|tiles?|frames?)[\\/]/i;

const PKG_MANAGER_BUILTINS = new Set([
  'install', 'i', 'ci', 'add', 'remove', 'rm', 'uninstall', 'update', 'upgrade', 'outdated',
  'init', 'publish', 'pack', 'link', 'unlink', 'login', 'logout', 'whoami', 'config', 'cache',
  'audit', 'fund', 'ls', 'list', 'view', 'info', 'search', 'doctor', 'help', 'version', 'exec',
  'dlx', 'create', 'why', 'dedupe', 'prune', 'rebuild', 'ping', 'token', 'access', 'owner',
  'team', 'org', 'deprecate', 'dist-tag', 'star', 'unstar', 'stars', 'bugs', 'docs', 'repo',
  'home', 'edit', 'explore', 'profile', 'hook', 'prefix', 'root', 'bin', 'completion',
]);

export function createRunnerContext(maxExpanded = MAX_RUNNER_EXPANSIONS) {
  return {
    pkgCache: new Map(),
    wsCache: new Map(),
    fileTextCache: new Map(),
    expandedCount: 0,
    maxExpanded,
    deadlineMs: Date.now() + RUNNER_EXPAND_TIME_BUDGET_MS,
    truncated: false,
  };
}

function readCachedJsonFile(filePath, ctx) {
  const k = pathKey(filePath);
  if (ctx?.pkgCache?.has(k)) return ctx.pkgCache.get(k);
  let parsed = null;
  if (!isUnsafeNetworkPath(filePath) && safeExistsSync(filePath)) {
    try {
      const st = statSync(filePath);
      if (st.isFile() && st.size > 0 && st.size <= MAX_RUNNER_MANIFEST_BYTES) {
        parsed = JSON.parse(readFileSync(filePath, 'utf8'));
      }
    } catch { /* ignore unreadable json */ }
  }
  if (ctx?.pkgCache) ctx.pkgCache.set(k, parsed);
  return parsed;
}

function readCachedTextFile(filePath, ctx) {
  const k = pathKey(filePath);
  if (ctx?.fileTextCache?.has(k)) return ctx.fileTextCache.get(k);
  let text = null;
  if (!isUnsafeNetworkPath(filePath) && safeExistsSync(filePath)) {
    try {
      const st = statSync(filePath);
      if (st.isFile() && st.size > 0 && st.size <= MAX_RUNNER_MANIFEST_BYTES) {
        text = readFileSync(filePath, 'utf8');
      }
    } catch { /* ignore unreadable text */ }
  }
  if (ctx?.fileTextCache) ctx.fileTextCache.set(k, text);
  return text;
}

function parsePnpmWorkspacePatterns(rootDir, ctx) {
  const patterns = [];
  for (const fname of ['pnpm-workspace.yaml', 'pnpm-workspace.yml']) {
    const text = readCachedTextFile(join(rootDir, fname), ctx);
    if (!text) continue;
    let inPackages = false;
    for (const rawLine of text.split(/\r?\n/)) {
      const line = rawLine.replace(/#.*$/, '');
      if (/^\s*packages\s*:\s*$/.test(line)) {
        inPackages = true;
        continue;
      }
      if (inPackages) {
        const itemM = line.match(/^\s*-\s*["']?([^"'\r\n]+?)["']?\s*$/);
        if (itemM) {
          const pat = itemM[1].trim();
          if (pat && !pat.startsWith('!')) patterns.push(pat);
        } else if (/^\S/.test(line)) {
          inPackages = false;
        }
      }
    }
    if (patterns.length > 0) break;
  }
  return patterns;
}

function discoverWorkspacePackages(rootDir, ctx) {
  const rk = pathKey(rootDir);
  if (ctx?.wsCache?.has(rk)) return ctx.wsCache.get(rk);

  const rootPkg = readCachedJsonFile(join(rootDir, 'package.json'), ctx);
  const rawPatterns = [];
  if (rootPkg && typeof rootPkg === 'object') {
    const ws = rootPkg.workspaces;
    if (Array.isArray(ws)) {
      for (const p of ws) if (typeof p === 'string' && p.trim() && !p.trim().startsWith('!')) rawPatterns.push(p.trim());
    } else if (ws && typeof ws === 'object' && Array.isArray(ws.packages)) {
      for (const p of ws.packages) if (typeof p === 'string' && p.trim() && !p.trim().startsWith('!')) rawPatterns.push(p.trim());
    }
  }
  for (const p of parsePnpmWorkspacePatterns(rootDir, ctx)) rawPatterns.push(p);

  const packages = [];
  const seenDir = new Set();
  const addWsDir = (absDir) => {
    if (!absDir || packages.length >= 64 || isUnsafeNetworkPath(absDir)) return;
    const norm = normPath(absDir);
    if (!norm) return;
    const dk = pathKey(norm);
    if (seenDir.has(dk)) return;
    const pkg = readCachedJsonFile(join(norm, 'package.json'), ctx);
    if (!pkg || typeof pkg !== 'object') return;
    seenDir.add(dk);
    const relPosix = norm.slice(rootDir.length).replace(/^[\\/]+/, '').replace(/\\/g, '/');
    packages.push({
      dir: norm,
      name: typeof pkg.name === 'string' ? pkg.name : basename(norm),
      base: basename(norm),
      relPosix,
      pkg,
    });
  };

  for (const pat of rawPatterns) {
    if (packages.length >= 64) break;
    const clean = pat.replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
    if (!clean || clean.includes('..')) continue;
    if (!clean.includes('*')) {
      addWsDir(join(rootDir, clean));
      continue;
    }
    const starIdx = clean.indexOf('*');
    const prefix = clean.slice(0, starIdx).replace(/\/+$/, '');
    const anchorDir = prefix ? join(rootDir, prefix) : rootDir;
    if (isUnsafeNetworkPath(anchorDir) || !safeExistsSync(anchorDir)) continue;
    const recurse = clean.includes('**');
    const queue = [{ d: anchorDir, depth: 0 }];
    const maxD = recurse ? 2 : 1;
    while (queue.length > 0 && packages.length < 64) {
      const { d, depth } = queue.shift();
      let ents;
      try {
        ents = readdirSync(d, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const ent of ents) {
        if (packages.length >= 64) break;
        if (!ent.isDirectory() || ent.isSymbolicLink()) continue;
        if (ent.name === 'node_modules' || ent.name === '.git') continue;
        const sub = join(d, ent.name);
        addWsDir(sub);
        if (depth + 1 < maxD) queue.push({ d: sub, depth: depth + 1 });
      }
    }
  }

  if (ctx?.wsCache) ctx.wsCache.set(rk, packages);
  return packages;
}

function resolveWorkspaceTargetDirs(rootDir, wsFilters, ctx) {
  const packages = discoverWorkspacePackages(rootDir, ctx);
  const dirs = [];
  const seen = new Set();
  const pushDir = (d) => {
    const k = pathKey(d);
    if (!seen.has(k)) {
      seen.add(k);
      dirs.push(d);
    }
  };
  for (const rawFilter of wsFilters) {
    if (rawFilter === '*') {
      for (const p of packages.slice(0, 16)) pushDir(p.dir);
      continue;
    }
    const clean = String(rawFilter || '')
      .trim()
      .replace(/^\.\.\.|\.\.\.$/g, '')
      .replace(/^\{|\}$/g, '')
      .replace(/^\.\//, '')
      .replace(/\\/g, '/')
      .replace(/\/+$/, '');
    if (!clean) continue;
    let matched = false;
    for (const p of packages) {
      if (
        p.name === clean ||
        p.base === clean ||
        p.relPosix === clean ||
        matchGlob(p.name, clean) ||
        matchGlob(p.relPosix, clean)
      ) {
        pushDir(p.dir);
        matched = true;
      }
    }
    if (!matched && !clean.includes('*')) {
      for (const cand of [join(rootDir, clean), join(rootDir, 'packages', clean), join(rootDir, 'apps', clean)]) {
        if (!isUnsafeNetworkPath(cand) && safeExistsSync(join(cand, 'package.json'))) {
          pushDir(normPath(cand));
          break;
        }
      }
    }
  }
  return dirs;
}

function expandPyprojectConsoleScript(seg, cwd, ctx) {
  const uvM =
    /^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+)*)(?:[^\s"'\\/]*[\\/])?(?:uv|poetry|pdm|hatch|rye)(?:\.exe)?\s+run\s+(.+)$/i.exec(
      seg,
    );
  if (!uvM) return [];
  const tokens = [];
  const tokRe = /"([^"\r\n]*)"|'([^'\r\n]*)'|([^\s"']+)/g;
  let tm;
  while ((tm = tokRe.exec(uvM[1].trim())) !== null && tokens.length < 16) {
    tokens.push(tm[1] ?? tm[2] ?? tm[3]);
  }
  let entry = null;
  let entryIdx = -1;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === '--') {
      if (i + 1 < tokens.length) {
        entry = tokens[i + 1];
        entryIdx = i + 1;
      }
      break;
    }
    if (t.startsWith('-')) {
      if (/^(?:--directory|--project|-C|--with|--python|-p|--group|--extra)$/.test(t) && i + 1 < tokens.length) i++;
      continue;
    }
    entry = t;
    entryIdx = i;
    break;
  }
  if (!entry || /[\\/.]/.test(entry) || /^(?:python\d*|py|pytest|node|npm|bash|sh|pwsh|powershell)$/i.test(entry)) {
    return [];
  }
  const pyprojPath = join(cwd, 'pyproject.toml');
  const toml = readCachedTextFile(pyprojPath, ctx);
  if (!toml) return [];
  let inScripts = false;
  const escapedEntry = entry.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const lineRe = new RegExp(`^\\s*["']?${escapedEntry}["']?\\s*=\\s*["']([A-Za-z_][A-Za-z0-9_.]*)(?::[A-Za-z_][A-Za-z0-9_]*)?["']`);
  for (const rawLine of toml.split(/\r?\n/)) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const secM = line.match(/^\[([^\]]+)\]$/);
    if (secM) {
      const sec = secM[1].trim();
      inScripts = sec === 'project.scripts' || sec === 'project.gui-scripts' || sec === 'tool.poetry.scripts';
      continue;
    }
    if (!inScripts) continue;
    const em = lineRe.exec(line);
    if (em) {
      const restArgs = tokens.slice(entryIdx + 1).join(' ');
      return [
        {
          cmd: `python -m ${em[1]}${restArgs ? ` ${restArgs}` : ''}`,
          cwd,
          id: `pyproject:${pathKey(pyprojPath)}:${entry}`,
          runnerScriptName: entry,
          isBuildLifecycle: false,
        },
      ];
    }
  }
  return [];
}

function isProductionAssetPipeline(seg, allContent, config) {
  const combined = `${seg}\n${allContent || ''}`;
  if (QC_CONTEXT_RE.test(combined) || NON_BUILD_QC_DIR_RE.test(combined)) return false;
  return PRODUCTION_ASSET_DIR_RE.test(combined);
}

/**
 * Expand project task-runner invocations into their underlying shell commands (each item carries the directory it
 * runs in) with shared manifest caching:
 * - npm / pnpm / yarn / bun / `node --run` package.json scripts, including workspaces (`-w`, `--filter`, `yarn workspace`)
 * - package exec forms (`npm exec [-w ws] [-c "cmd" | -- cmd]`, `npx`, `pnpm [--filter ws] exec|dlx`, `yarn [workspace ws] exec|dlx`)
 * - `turbo run <task> [--filter ...]`, `nx run <proj>:<target>` / `nx <target> <proj>` / `nx run-many -t ...`
 * - `just <recipe>` (justfile dependencies included), `make <target>` (prerequisite chains included)
 * - `uv` / `poetry` / `pdm` / `hatch` / `rye run <console-script>` from pyproject.toml
 */
export function expandTaskRunnerCommands(seg, cwd, ctx = null) {
  const s = String(seg ?? '').trim();
  if (!s) return [];
  if (ctx && (ctx.expandedCount >= ctx.maxExpanded || Date.now() > ctx.deadlineMs)) {
    ctx.truncated = true;
    return [];
  }

  const pyScripts = expandPyprojectConsoleScript(s, cwd, ctx);
  if (pyScripts.length > 0) return pyScripts;

  const bare = s.replace(/^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:"[^"]*"|'[^']*'|[^\s]+)\s+)*)/, '');
  const head = /^(?:"([^"]+)"|'([^']+)'|(\S+))\s*([\s\S]*)$/.exec(bare);
  if (!head) return [];
  const binTok = head[1] || head[2] || head[3] || '';
  const binName = basename(binTok.replace(/\\/g, '/')).toLowerCase().replace(/\.(?:cmd|exe|bat|ps1)$/, '');
  const rest = head[4] || '';
  const tokens = tokenizeRunnerArgs(rest);

  switch (binName) {
    case 'npm':
    case 'pnpm':
    case 'yarn':
    case 'bun':
    case 'node':
      return expandPackageManagerCommand(binName, tokens, cwd, ctx);
    case 'npx':
    case 'pnpx':
    case 'bunx': {
      const wsFilters = [];
      return expandPackageExec(parseExecArgs(tokens, wsFilters), wsFilters, cwd, ctx);
    }
    case 'lerna':
      return expandLernaCommand(tokens, cwd, ctx);
    case 'turbo':
      return expandTurboCommand(tokens, cwd, ctx);
    case 'nx':
      return expandNxCommand(tokens, cwd, ctx);
    case 'just':
      return expandJustCommand(tokens, cwd, ctx);
    case 'make':
    case 'gmake':
    case 'mingw32-make':
      return expandMakeCommand(tokens, cwd, ctx);
    default:
      return expandNodeBinShim(binName, rest, cwd);
  }
}

const SHIM_DIR_PREFIX_RE = /^(?:\$basedir|\$\(dirname\s+"?\$0"?\)|\$\{0%\/\*\}|%~dp0|%dp0%)[\\/]?/;
const SHIM_SCRIPT_RE =
  /(?:^|["'\s])((?:\$basedir|\$\(dirname\s+"?\$0"?\)|\$\{0%\/\*\}|%~dp0|%dp0%)[\\/]?[^"'\s]+?\.(?:mjs|cjs|js|ts))(?=["'\s]|$)/;

/**
 * A program in node_modules/.bin whose shim runs a project file (not a file inside an installed package) expands to
 * `node <file>`, so that file is inspected like any script the command runs.
 */
function expandNodeBinShim(binName, rest, cwd) {
  if (!/^[a-z0-9@._-]{1,64}$/i.test(binName) || !cwd || isUnsafeNetworkPath(cwd)) return [];
  let dir = normPath(cwd);
  for (let depth = 0; depth < 6 && dir; depth++) {
    const binDir = join(dir, 'node_modules', '.bin');
    for (const name of existsCached(binDir) ? [binName, `${binName}.cmd`] : []) {
      const shim = join(binDir, name);
      if (!existsCached(shim)) continue;
      const script = resolveShimScript(shim, binDir);
      if (!script) return [];
      return [
        {
          cmd: `node "${script}"${rest ? ` ${rest}` : ''}`,
          cwd,
          id: `shim:${pathKey(script)}`,
          runnerScriptName: binName,
          isBuildLifecycle: false,
        },
      ];
    }
    const parent = dirname(dir);
    if (!parent || parent === dir) break;
    dir = parent;
  }
  return [];
}

function resolveShimScript(shim, binDir) {
  let target = null;
  try {
    const real = realpathSync(shim);
    if (/\.(?:mjs|cjs|js|ts)$/i.test(real) && pathKey(real) !== pathKey(shim)) target = real;
  } catch {
    return null;
  }
  if (!target) {
    let text = '';
    try {
      if (statSync(shim).size > 16384) return null;
      text = readFileSync(shim, 'utf8');
    } catch {
      return null;
    }
    const m = SHIM_SCRIPT_RE.exec(text);
    if (!m) return null;
    target = normPath(m[1].replace(SHIM_DIR_PREFIX_RE, ''), binDir);
  }
  if (!target || isUnsafeNetworkPath(target) || /[\\/]node_modules[\\/]/i.test(target) || !existsCached(target)) return null;
  return target;
}

function tokenizeRunnerArgs(rest) {
  const tokens = [];
  const tokRe = /"((?:[^"\\]|\\.)*)"|'([^']*)'|([^\s"']+)/g;
  let tm;
  while ((tm = tokRe.exec(String(rest || '').trim())) !== null && tokens.length < 64) {
    tokens.push(tm[1] !== undefined ? tm[1].replace(/\\(["\\$`])/g, '$1') : (tm[2] ?? tm[3]));
  }
  return tokens;
}

function quoteShellTokens(tokens) {
  return tokens
    .map((t) => (/^[A-Za-z0-9_@%+=:,./\\-]+$/.test(t) ? t : `"${String(t).replace(/(["\\$`])/g, '\\$1')}"`))
    .join(' ');
}

/** Parse the arguments after an exec-style subcommand: `-c "cmd"`, `--call=cmd`, `-- cmd args`, or `bin args`. */
function parseExecArgs(tokens, wsFilters) {
  for (let j = 0; j < tokens.length; j++) {
    const t = tokens[j];
    if (t === '--') return quoteShellTokens(tokens.slice(j + 1));
    if ((t === '-c' || t === '--call' || t === '--shell-mode') && j + 1 < tokens.length) return tokens[j + 1];
    if (t.startsWith('--call=')) return t.slice(7);
    if ((t === '-w' || t === '--workspace' || t === '--filter' || t === '-F') && j + 1 < tokens.length) {
      wsFilters.push(tokens[++j]);
      continue;
    }
    if (/^--(?:workspace|filter)=/.test(t)) {
      wsFilters.push(t.slice(t.indexOf('=') + 1));
      continue;
    }
    if (t === '--workspaces' || t === '-ws' || t === '-r' || t === '--recursive') {
      wsFilters.push('*');
      continue;
    }
    if ((t === '-p' || t === '--package' || t === '--prefix' || t === '--dir' || t === '-C') && j + 1 < tokens.length) {
      j++;
      continue;
    }
    if (t.startsWith('-')) continue;
    return quoteShellTokens(tokens.slice(j));
  }
  return '';
}

/** `lerna run <script>` runs a package script in every matching package; `lerna exec -- <cmd>` runs a command there. */
function expandLernaCommand(tokens, cwd, ctx) {
  const sub = tokens[0];
  if (sub !== 'run' && sub !== 'exec') return [];
  const scopes = [];
  const positional = [];
  let execCmd = '';
  for (let j = 1; j < tokens.length; j++) {
    const t = tokens[j];
    if (t === '--') {
      execCmd = quoteShellTokens(tokens.slice(j + 1));
      break;
    }
    if (t === '--scope' && j + 1 < tokens.length) {
      scopes.push(tokens[++j]);
      continue;
    }
    if (t.startsWith('--scope=')) {
      scopes.push(t.slice(8));
      continue;
    }
    if (/^--(?:ignore|concurrency|since|npm-client|loglevel)$/.test(t)) {
      j++;
      continue;
    }
    if (t.startsWith('-')) continue;
    positional.push(t);
  }
  const dirs = resolveWorkspaceTargetDirs(cwd, scopes.length > 0 ? scopes : ['*'], ctx);
  if (sub === 'run') {
    return positional[0] ? dirs.flatMap((dir) => packageScriptItems(dir, positional[0], ctx, 'lerna')) : [];
  }
  const cmd = execCmd || quoteShellTokens(positional);
  return cmd
    ? dirs.map((dir) => ({ cmd, cwd: dir, id: `lerna-exec:${pathKey(dir)}:${cmd}`, runnerScriptName: 'exec', isBuildLifecycle: false }))
    : [];
}

function expandPackageExec(execCmd, wsFilters, pkgDir, ctx) {
  if (!execCmd || isUnsafeNetworkPath(pkgDir)) return [];
  const dirs = wsFilters.length > 0 ? resolveWorkspaceTargetDirs(pkgDir, wsFilters, ctx) : [pkgDir];
  return dirs.map((dir) => ({
    cmd: execCmd,
    cwd: dir,
    id: `exec:${pathKey(dir)}:${execCmd}`,
    runnerScriptName: 'exec',
    isBuildLifecycle: false,
  }));
}

function packageScriptItems(targetDir, scriptName, ctx, idPrefix = 'pkg') {
  const pkgPath = join(targetDir, 'package.json');
  const pkg = readCachedJsonFile(pkgPath, ctx);
  const scripts = pkg && typeof pkg === 'object' && pkg.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : null;
  if (!scripts) return [];
  const out = [];
  const isBuildLifecycle = BUILD_LIFECYCLE_SCRIPT_RE.test(scriptName);
  for (const k of [`pre${scriptName}`, scriptName, `post${scriptName}`]) {
    if (typeof scripts[k] === 'string' && scripts[k].trim()) {
      out.push({ cmd: scripts[k].trim(), cwd: targetDir, id: `${idPrefix}:${pathKey(pkgPath)}:${k}`, runnerScriptName: k, isBuildLifecycle });
    }
  }
  return out;
}

function expandPackageManagerCommand(rawBin, tokens, cwd, ctx) {
  let pkgDir = cwd;
  let scriptName = null;
  let modeRun = false;
  const wsFilters = [];
  let yarnWsStage = 0; // 1 = awaiting workspace name after `yarn workspace`

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === '--') break;
    if ((t === '--prefix' || t === '-C' || t === '--cwd' || t === '--dir') && i + 1 < tokens.length) {
      const cand = tokens[++i];
      if (cand && !isUnsafeNetworkPath(cand, cwd)) pkgDir = normPath(cand, cwd);
      continue;
    }
    if (/^--(?:prefix|cwd|dir)=/.test(t)) {
      const cand = t.slice(t.indexOf('=') + 1);
      if (cand && !isUnsafeNetworkPath(cand, cwd)) pkgDir = normPath(cand, cwd);
      continue;
    }
    if ((t === '-w' || t === '--workspace' || t === '--filter' || t === '-F') && i + 1 < tokens.length) {
      wsFilters.push(tokens[++i]);
      continue;
    }
    if (/^(?:--workspace|-w|--filter|-F)=/.test(t)) {
      wsFilters.push(t.slice(t.indexOf('=') + 1));
      continue;
    }
    if (t === '--workspaces' || t === '-ws' || (rawBin === 'pnpm' && (t === '-r' || t === '--recursive'))) {
      wsFilters.push('*');
      continue;
    }
    if (rawBin === 'node') {
      if (t === '--run' && i + 1 < tokens.length) {
        scriptName = tokens[++i];
        break;
      }
      if (t.startsWith('--run=')) {
        scriptName = t.slice(6);
        break;
      }
      continue;
    }
    if (t.startsWith('-')) continue;
    if (yarnWsStage === 1) {
      wsFilters.push(t);
      yarnWsStage = 0;
      continue;
    }
    if (!scriptName) {
      const low = t.toLowerCase();
      if (rawBin === 'yarn' && low === 'workspace') {
        yarnWsStage = 1;
        continue;
      }
      if (rawBin === 'yarn' && low === 'workspaces') {
        wsFilters.push('*');
        if (tokens[i + 1] === 'foreach') i++;
        continue;
      }
      // Package exec subcommands run an arbitrary command inside the (workspace) package directory
      if (
        !modeRun &&
        (((rawBin === 'npm' || rawBin === 'bun') && (low === 'exec' || low === 'x')) ||
          ((rawBin === 'pnpm' || rawBin === 'yarn') && (low === 'exec' || low === 'dlx')))
      ) {
        return expandPackageExec(parseExecArgs(tokens.slice(i + 1), wsFilters), wsFilters, pkgDir, ctx);
      }
      if (!modeRun && (low === 'run' || low === 'run-script')) {
        modeRun = true;
        continue;
      }
      if (modeRun) {
        scriptName = t;
        continue;
      }
      // Shorthand (`npm test`, `npm start`, `pnpm previews`, `yarn previews`, `yarn workspace web previews`)
      if (rawBin === 'npm') {
        if (low === 'test' || low === 't' || low === 'tst') scriptName = 'test';
        else if (low === 'start' || low === 'stop' || low === 'restart') scriptName = low;
        else break;
        continue;
      }
      if ((rawBin === 'pnpm' || rawBin === 'yarn' || rawBin === 'bun') && !PKG_MANAGER_BUILTINS.has(low)) {
        scriptName = t;
        continue;
      }
      break;
    }
  }

  if (!scriptName || isUnsafeNetworkPath(pkgDir)) return [];
  const targetDirs = wsFilters.length > 0 ? resolveWorkspaceTargetDirs(pkgDir, wsFilters, ctx) : [pkgDir];
  const out = [];
  for (const targetDir of targetDirs) out.push(...packageScriptItems(targetDir, scriptName, ctx));
  return out;
}

/** Walk up from `startDir` (max 6 levels) to the first directory containing one of `markers`. */
function findRunnerRoot(startDir, markers, ctx) {
  let cur = normPath(startDir);
  for (let i = 0; i < 7 && cur; i++) {
    if (isUnsafeNetworkPath(cur)) return null;
    for (const mk of markers) {
      if (readCachedTextFile(join(cur, mk), ctx) !== null) return cur;
    }
    const parent = dirname(cur);
    if (!parent || parent === cur) break;
    cur = parent;
  }
  return null;
}

function expandTurboCommand(tokens, cwd, ctx) {
  const tasks = [];
  const filters = [];
  let dir = cwd;
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === '--') break;
    if ((t === '--filter' || t === '-F') && i + 1 < tokens.length) {
      filters.push(tokens[++i]);
      continue;
    }
    if (t.startsWith('--filter=')) {
      filters.push(t.slice(9));
      continue;
    }
    if (t === '--cwd' && i + 1 < tokens.length) {
      dir = normPath(tokens[++i], cwd);
      continue;
    }
    if (t.startsWith('--cwd=')) {
      dir = normPath(t.slice(6), cwd);
      continue;
    }
    if (t.startsWith('-')) continue;
    if (t === 'run' && tasks.length === 0) continue;
    tasks.push(t);
  }
  if (tasks.length === 0 || isUnsafeNetworkPath(dir)) return [];
  const root = findRunnerRoot(dir, ['turbo.json'], ctx) || dir;
  const turboCfg = readCachedJsonFile(join(root, 'turbo.json'), ctx);
  const taskDefs = (turboCfg && typeof turboCfg === 'object' && (turboCfg.tasks || turboCfg.pipeline)) || {};
  const packages = discoverWorkspacePackages(root, ctx);
  const allDirs = [root, ...packages.map((p) => p.dir)];
  const cleanFilters = filters.filter((f) => !/^\[.*\]$/.test(f));
  const targetDirs = cleanFilters.length > 0 ? resolveWorkspaceTargetDirs(root, cleanFilters, ctx) : allDirs;
  const out = [];
  const seenTask = new Set();
  const queue = tasks.map((t) => ({ task: t, dirs: targetDirs }));
  while (queue.length > 0 && out.length < 256) {
    const { task, dirs } = queue.shift();
    const hashIdx = task.indexOf('#');
    const taskName = hashIdx >= 0 ? task.slice(hashIdx + 1) : task;
    const taskDirs = hashIdx >= 0 ? resolveWorkspaceTargetDirs(root, [task.slice(0, hashIdx)], ctx) : dirs;
    const key = `${taskName}\0${taskDirs.map((d) => pathKey(d)).join('|')}`;
    if (!taskName || seenTask.has(key)) continue;
    seenTask.add(key);
    for (const d of taskDirs) out.push(...packageScriptItems(d, taskName, ctx, 'turbo'));
    const def = taskDefs[taskName] || taskDefs[`//#${taskName}`];
    const deps = def && Array.isArray(def.dependsOn) ? def.dependsOn : [];
    for (const dep of deps.slice(0, 16)) {
      if (typeof dep !== 'string' || !dep.trim()) continue;
      queue.push(dep.startsWith('^') ? { task: dep.slice(1), dirs: allDirs } : { task: dep, dirs: taskDirs });
    }
  }
  return out;
}

/** Discover Nx projects: workspace packages plus `project.json` files (bounded directory walk). */
function discoverNxProjects(root, ctx) {
  const rk = `nx:${pathKey(root)}`;
  if (ctx?.wsCache?.has(rk)) return ctx.wsCache.get(rk);
  const projects = [];
  const seen = new Set();
  const addProject = (dir, name, projectJson, pkg) => {
    const k = pathKey(dir);
    if (seen.has(k) || projects.length >= 256) return;
    seen.add(k);
    projects.push({ dir, name, projectJson, pkg });
  };
  for (const p of discoverWorkspacePackages(root, ctx)) {
    const pj = readCachedJsonFile(join(p.dir, 'project.json'), ctx);
    addProject(p.dir, (pj && typeof pj.name === 'string' && pj.name) || p.name, pj, p.pkg);
  }
  const queue = [{ d: root, depth: 0 }];
  let visited = 0;
  while (queue.length > 0 && visited < 400) {
    const { d, depth } = queue.shift();
    visited++;
    const pj = readCachedJsonFile(join(d, 'project.json'), ctx);
    if (pj && typeof pj === 'object') {
      const pkg = readCachedJsonFile(join(d, 'package.json'), ctx);
      addProject(d, (typeof pj.name === 'string' && pj.name) || (pkg && typeof pkg.name === 'string' && pkg.name) || basename(d), pj, pkg);
    }
    if (depth >= 3) continue;
    let ents;
    try {
      ents = readdirSync(d, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const ent of ents) {
      if (!ent.isDirectory() || ent.isSymbolicLink()) continue;
      const low = ent.name.toLowerCase();
      if (low.startsWith('.') || low === 'node_modules' || low === 'dist' || low === 'build' || low === 'coverage' || low === 'tmp') continue;
      queue.push({ d: join(d, ent.name), depth: depth + 1 });
    }
  }
  if (ctx?.wsCache) ctx.wsCache.set(rk, projects);
  return projects;
}

function nxTargetItems(root, project, target, ctx, seen, depth = 0) {
  const out = [];
  const key = `${pathKey(project.dir)}#${target}`;
  if (!target || seen.has(key) || depth > 4) return out;
  seen.add(key);
  const def = project.projectJson?.targets?.[target];
  if (def && typeof def === 'object') {
    const deps = Array.isArray(def.dependsOn) ? def.dependsOn : [];
    for (const dep of deps.slice(0, 16)) {
      const depTarget = typeof dep === 'string' ? dep.replace(/^\^/, '') : (dep && typeof dep.target === 'string' ? dep.target : '');
      if (depTarget) out.push(...nxTargetItems(root, project, depTarget, ctx, seen, depth + 1));
    }
    const opts = def.options && typeof def.options === 'object' ? def.options : {};
    const runCwd = typeof opts.cwd === 'string' && opts.cwd ? normPath(opts.cwd, root) : root;
    const cmds = [];
    if (typeof def.command === 'string') cmds.push(def.command);
    if (typeof opts.command === 'string') cmds.push(opts.command);
    if (Array.isArray(opts.commands)) {
      for (const c of opts.commands.slice(0, 32)) {
        if (typeof c === 'string') cmds.push(c);
        else if (c && typeof c.command === 'string') cmds.push(c.command);
      }
    }
    cmds.forEach((c, idx) => {
      if (c.trim()) out.push({ cmd: c.trim(), cwd: runCwd, id: `nx:${key}:${idx}`, runnerScriptName: target, isBuildLifecycle: BUILD_LIFECYCLE_SCRIPT_RE.test(target) });
    });
    if (typeof opts.script === 'string') out.push(...packageScriptItems(project.dir, opts.script, ctx, 'nx'));
    if (cmds.length > 0 || typeof opts.script === 'string') return out;
  }
  out.push(...packageScriptItems(project.dir, target, ctx, 'nx'));
  return out;
}

function expandNxCommand(tokens, cwd, ctx) {
  if (isUnsafeNetworkPath(cwd)) return [];
  const root = findRunnerRoot(cwd, ['nx.json'], ctx) || cwd;
  const projects = discoverNxProjects(root, ctx);
  const byName = (name) => projects.filter((p) => p.name === name || basename(p.dir) === name);
  const pairs = []; // { projects, target }
  const positional = [];
  let targets = [];
  let projectFilter = [];
  let mode = '';
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if (t === '--') break;
    if ((t === '-t' || t === '--target' || t === '--targets') && i + 1 < tokens.length) {
      targets.push(...tokens[++i].split(','));
      continue;
    }
    if (/^--targets?=/.test(t)) {
      targets.push(...t.slice(t.indexOf('=') + 1).split(','));
      continue;
    }
    if ((t === '-p' || t === '--projects' || t === '--project') && i + 1 < tokens.length) {
      projectFilter.push(...tokens[++i].split(','));
      continue;
    }
    if (/^--projects?=/.test(t)) {
      projectFilter.push(...t.slice(t.indexOf('=') + 1).split(','));
      continue;
    }
    if (t.startsWith('-')) continue;
    if (!mode && (t === 'run' || t === 'run-many' || t === 'affected' || t === 'exec')) {
      mode = t;
      continue;
    }
    positional.push(t);
  }
  targets = targets.map((x) => x.trim()).filter(Boolean);
  projectFilter = projectFilter.map((x) => x.trim()).filter(Boolean);
  if (mode === 'run-many' || mode === 'affected') {
    const projs = projectFilter.length > 0 ? projectFilter.flatMap(byName) : projects;
    for (const tg of targets) pairs.push({ projects: projs, target: tg });
  } else {
    const first = positional[0] || '';
    if (first.includes(':')) {
      const [projName, tg] = first.split(':');
      pairs.push({ projects: byName(projName), target: tg });
    } else if (first && positional[1]) {
      pairs.push({ projects: byName(positional[1]), target: first });
    } else if (first) {
      const here = projects.filter((p) => pathKey(p.dir) === pathKey(cwd));
      pairs.push({ projects: here.length > 0 ? here : byName(first), target: first });
    }
  }
  const out = [];
  const seen = new Set();
  for (const { projects: projs, target } of pairs) {
    for (const p of projs.slice(0, 64)) out.push(...nxTargetItems(root, p, target, ctx, seen));
  }
  return out;
}

const JUSTFILE_NAMES = ['justfile', '.justfile', 'Justfile', 'JUSTFILE'];

function parseJustfile(text) {
  const recipes = new Map();
  const vars = new Map();
  let firstRecipe = null;
  let current = null;
  const lines = text.split(/\r?\n/);
  for (const rawLine of lines) {
    if (current && /^[ \t]+\S/.test(rawLine)) {
      current.body.push(rawLine);
      continue;
    }
    if (!rawLine.trim() || /^\s*#/.test(rawLine)) {
      if (current && rawLine.trim() === '') current.body.push('');
      continue;
    }
    current = null;
    if (/^\s*\[/.test(rawLine) || /^\s*(?:set|alias|import|mod)\b/.test(rawLine)) continue;
    const vm = /^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_-]*)\s*:=\s*(.*)$/.exec(rawLine);
    if (vm) {
      const v = vm[2].trim().replace(/^(['"])(.*)\1$/, '$2');
      vars.set(vm[1], v);
      continue;
    }
    const rm = /^@?([A-Za-z_][A-Za-z0-9_-]*)((?:\s+[^:]*?)?)\s*:(?!=)(.*)$/.exec(rawLine);
    if (!rm) continue;
    const deps = [];
    for (const d of rm[3].replace(/#.*$/, '').split(/\s+|&&/)) {
      const name = d.replace(/^\(|\)$/g, '').replace(/\(.*$/, '').trim();
      if (/^[A-Za-z_][A-Za-z0-9_-]*$/.test(name)) deps.push(name);
    }
    current = { name: rm[1], deps, body: [] };
    recipes.set(rm[1], current);
    if (!firstRecipe) firstRecipe = rm[1];
  }
  return { recipes, vars, firstRecipe };
}

function justRecipeCommand(recipe, vars) {
  const body = recipe.body.slice();
  while (body.length > 0 && !body[body.length - 1].trim()) body.pop();
  if (body.length === 0) return '';
  const indent = Math.min(...body.filter((l) => l.trim()).map((l) => /^[ \t]*/.exec(l)[0].length));
  const lines = body.map((l) => l.slice(indent).replace(/\{\{\s*([A-Za-z_][A-Za-z0-9_-]*)\s*\}\}/g, (full, n) => (vars.has(n) ? vars.get(n) : full)));
  const shebang = /^#!\s*(?:\S*\/env\s+)?(\S+)/.exec(lines[0] || '');
  if (shebang) {
    const interp = basename(shebang[1]).toLowerCase();
    const bodyText = lines.slice(1).join('\n');
    if (/^(?:python\d*(?:\.\d+)?|pypy3?)$/.test(interp)) return `python - <<'VG_JUST_EOF'\n${bodyText}\nVG_JUST_EOF`;
    if (/^(?:node|bun|deno)$/.test(interp)) return `node - <<'VG_JUST_EOF'\n${bodyText}\nVG_JUST_EOF`;
    if (/^(?:pwsh|powershell)$/.test(interp)) return `pwsh -Command - <<'VG_JUST_EOF'\n${bodyText}\nVG_JUST_EOF`;
    return bodyText;
  }
  return lines.map((l) => l.replace(/^[@-]+/, '')).join('\n');
}

function expandJustCommand(tokens, cwd, ctx) {
  let justfilePath = null;
  let workDir = null;
  const names = [];
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if ((t === '-f' || t === '--justfile') && i + 1 < tokens.length) {
      justfilePath = normPath(tokens[++i], cwd);
      continue;
    }
    if ((t === '-d' || t === '--working-directory') && i + 1 < tokens.length) {
      workDir = normPath(tokens[++i], cwd);
      continue;
    }
    if (t === '--set' && i + 2 < tokens.length) {
      i += 2;
      continue;
    }
    if (t.startsWith('-')) continue;
    names.push(t);
  }
  if (!justfilePath) {
    let cur = normPath(cwd);
    for (let i = 0; i < 7 && cur && !justfilePath; i++) {
      if (isUnsafeNetworkPath(cur)) return [];
      for (const n of JUSTFILE_NAMES) {
        if (readCachedTextFile(join(cur, n), ctx) !== null) {
          justfilePath = join(cur, n);
          break;
        }
      }
      const parent = dirname(cur);
      if (!parent || parent === cur) break;
      cur = parent;
    }
  }
  if (!justfilePath || isUnsafeNetworkPath(justfilePath)) return [];
  const text = readCachedTextFile(justfilePath, ctx);
  if (!text) return [];
  const { recipes, vars, firstRecipe } = parseJustfile(text);
  const runDir = workDir || dirname(justfilePath);
  // Positional tokens after a recipe may be its arguments; keep only names that are recipes (or the default recipe).
  const requested = names.filter((n) => recipes.has(n));
  if (requested.length === 0 && firstRecipe) requested.push(recipes.has('default') ? 'default' : firstRecipe);
  const out = [];
  const seen = new Set();
  const visit = (name, depth) => {
    if (seen.has(name) || depth > 16 || out.length >= 128) return;
    seen.add(name);
    const r = recipes.get(name);
    if (!r) return;
    for (const d of r.deps) visit(d, depth + 1);
    const cmd = justRecipeCommand(r, vars);
    if (cmd.trim()) out.push({ cmd, cwd: runDir, id: `just:${pathKey(justfilePath)}:${name}`, runnerScriptName: name, isBuildLifecycle: BUILD_LIFECYCLE_SCRIPT_RE.test(name) });
  };
  for (const n of requested) visit(n, 0);
  return out;
}

function parseMakefile(text, cliVars) {
  const rawLines = text.split(/\r?\n/);
  // Join backslash line continuations
  const lines = [];
  for (let i = 0; i < rawLines.length; i++) {
    let line = rawLines[i];
    while (/\\$/.test(line) && i + 1 < rawLines.length) {
      line = `${line.slice(0, -1)} ${rawLines[++i].replace(/^\s+/, '')}`;
    }
    lines.push(line);
  }
  const vars = new Map([['MAKE', 'make']]);
  for (const [k, v] of cliVars) vars.set(k, v);
  const rules = new Map(); // target -> { prereqs: [], recipe: [] }
  let firstTarget = null;
  let current = null;
  for (const line of lines) {
    if (/^\t/.test(line)) {
      if (current) {
        const cleaned = line.replace(/^\t[@+-]*/, '').trim();
        if (cleaned) for (const r of current) r.recipe.push(cleaned);
      }
      continue;
    }
    if (!line.trim() || /^\s*#/.test(line)) continue;
    const vm = line.match(/^(?:override\s+|export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(:{1,3}|\?|\+|!)?=\s*(.*)$/);
    if (vm) {
      const vName = vm[1];
      const op = vm[2] || '';
      const vVal = vm[3].trim();
      current = null;
      if (cliVars.has(vName)) continue;
      if (op === '?') {
        if (!vars.has(vName)) vars.set(vName, vVal);
      } else if (op === '+') {
        vars.set(vName, vars.has(vName) ? `${vars.get(vName)} ${vVal}`.trim() : vVal);
      } else {
        vars.set(vName, vVal);
      }
      continue;
    }
    const rm = line.match(/^([^:=#\t][^:=#]*?)\s*::?(?!=)\s*([^;#]*?)(?:\s*;\s*(.*))?\s*$/);
    if (!rm) {
      current = null;
      continue;
    }
    const targets = rm[1].trim().split(/\s+/).filter((t) => t && !t.includes('%'));
    const prereqs = rm[2].split('|')[0].trim().split(/\s+/).filter(Boolean);
    current = [];
    for (const t of targets) {
      if (t.startsWith('.')) continue;
      let r = rules.get(t);
      if (!r) {
        r = { prereqs: [], recipe: [] };
        rules.set(t, r);
      }
      r.prereqs.push(...prereqs);
      if (rm[3] && rm[3].trim()) r.recipe.push(rm[3].trim());
      current.push(r);
      if (!firstTarget) firstTarget = t;
    }
  }
  const substituteVars = (rawLine) => {
    let res = rawLine;
    for (let pass = 0; pass < 4; pass++) {
      const next = res.replace(/\$(?:\(([A-Za-z_][A-Za-z0-9_]*)\)|\{([A-Za-z_][A-Za-z0-9_]*)\})/g, (full, a, b) => {
        const name = a || b;
        return vars.has(name) ? vars.get(name) : full;
      });
      if (next === res) break;
      res = next;
    }
    return res;
  };
  return { rules, firstTarget, substituteVars };
}

function expandMakeCommand(tokens, cwd, ctx) {
  let makeDir = cwd;
  let makefileArg = null;
  const targets = [];
  const cliVars = new Map();
  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    if ((t === '-C' || t === '--directory') && i + 1 < tokens.length) {
      const cand = tokens[++i];
      if (cand && !isUnsafeNetworkPath(cand, cwd)) makeDir = normPath(cand, makeDir);
      continue;
    }
    if (/^--directory=/.test(t) || /^-C\S/.test(t)) {
      const cand = t.startsWith('-C') ? t.slice(2) : t.slice(12);
      if (cand && !isUnsafeNetworkPath(cand, cwd)) makeDir = normPath(cand, makeDir);
      continue;
    }
    if ((t === '-f' || t === '--file' || t === '--makefile') && i + 1 < tokens.length) {
      makefileArg = tokens[++i];
      continue;
    }
    if (t.startsWith('-')) continue;
    if (t.includes('=')) {
      const eqIdx = t.indexOf('=');
      const vn = t.slice(0, eqIdx).trim();
      if (vn) cliVars.set(vn, t.slice(eqIdx + 1).trim());
      continue;
    }
    targets.push(t);
  }
  if (isUnsafeNetworkPath(makeDir)) return [];
  const candidates = makefileArg ? [normPath(makefileArg, makeDir)] : ['GNUmakefile', 'makefile', 'Makefile'].map((n) => join(makeDir, n));
  for (const mfPath of candidates) {
    if (isUnsafeNetworkPath(mfPath)) continue;
    const mfText = readCachedTextFile(mfPath, ctx);
    if (!mfText) continue;
    const { rules, firstTarget, substituteVars } = parseMakefile(mfText, cliVars);
    const wanted = targets.length > 0 ? targets : (firstTarget ? [firstTarget] : []);
    const out = [];
    const seen = new Set();
    // Prerequisites run before the target's own recipe; walk them depth-first with cycle detection.
    const visit = (target, depth) => {
      if (seen.has(target) || depth > 24 || out.length >= 256) return;
      seen.add(target);
      const r = rules.get(target);
      if (!r) return;
      for (const p of r.prereqs) visit(p, depth + 1);
      r.recipe.forEach((line, idx) => {
        const cmd = substituteVars(line);
        if (cmd.trim()) {
          out.push({ cmd, cwd: makeDir, id: `make:${pathKey(mfPath)}:${target}:${idx}`, runnerScriptName: target, isBuildLifecycle: BUILD_LIFECYCLE_SCRIPT_RE.test(target) });
        }
      });
    };
    for (const t of wanted) visit(t, 0);
    return out;
  }
  return [];
}

/**
 * PreToolUse: Block shell commands that create downscaled QC media, contact sheets, or PDF-wrapped oversized images
 * across ffmpeg, ImageMagick, vips/vipsthumbnail, ffmpegthumbnailer, Pillow/OpenCV/NumPy/PyTorch/skimage/matplotlib,
 * sharp/jimp/canvas, PowerShell/.NET Bitmap, piped here-string scripts, command substitutions
 * (`visual-guard inspect $(ffmpeg ...)`), monorepo task runners (`npm -w`, `pnpm --filter`, `yarn workspace`,
 * `make`, `uv run`), and helper scripts written earlier (including `src/` layouts, `PYTHONPATH`, and `sys.path` import chains).
 */
const SH_ASSIGN_RE =
  /^\s*(?:export\s+|local\s+|readonly\s+|declare\s+(?:-[A-Za-z]+\s+)*)?([A-Za-z_][A-Za-z0-9_]*)=("(?:[^"\\]|\\.)*"|'[^']*'|\$\((?:[^()]|\([^()]*\))*\)|`[^`]*`|[^\s"'`;&|<>]*)\s*$/;
const PS_ASSIGN_RE = /^\s*\$(?:env:)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([\s\S]+?)\s*$/i;
const SH_FILE_READ_EXPR_RE =
  /^["']?(?:\$\(\s*(?:cat|<|Get-Content|gc|type)\s+(?:-Raw\s+)?(?:-(?:Path|LiteralPath)\s+)?["']?([^\s"'()]{1,512})["']?(?:\s+-Raw)?\s*\)|`\s*cat\s+["']?([^\s"'`]{1,512})["']?\s*`)["']?$/i;
const PS_FILE_READ_EXPR_RE =
  /^\(?\s*(?:Get-Content|gc|cat|type)\s+(?:-Raw\s+)?(?:-(?:Path|LiteralPath)\s+)?["']?([^\s"'()|;]{1,512})["']?(?:\s+-Raw)?(?:\s*\|\s*Out-String)?\s*\)?$|^\[(?:System\.)?IO\.File\]::ReadAllText\(\s*["']([^"'\r\n]{1,512})["']\s*\)$/i;
const FILE_READ_SUBST_RE =
  /\$\(\s*(?:cat|<|Get-Content|gc|type)\s+(?:-Raw\s+)?(?:-(?:Path|LiteralPath)\s+)?["']?([^\s"'()]{1,512})["']?(?:\s+-Raw)?\s*\)|`\s*cat\s+["']?([^\s"'`]{1,512})["']?\s*`/g;
const PS_INVOKE_RE = /(?:^|[\s"'\\/&(])(?:powershell|pwsh)(?:\.exe)?(?:["'\s]|$)/i;
const PS_ENC_DYNAMIC_ARG_RE =
  /(?:^|\s)["']?[-\/‐-―−](?:ec|e(?:n(?:c(?:o(?:d(?:e(?:d(?:c(?:o(?:m(?:m(?:a(?:n(?:d)?)?)?)?)?)?)?)?)?)?)?)?)?)["']?(?:\s+|:)["']?(?:\$|\(|`|%[A-Za-z_])/i;
const MAX_SUBST_FILE_BYTES = 1024 * 1024;

/** Read a small text file referenced by `$(cat f)` / `Get-Content f` (`null` when missing or too large). */
function readSubstitutedFile(rawPath, cwd) {
  if (!rawPath || isUnsafeNetworkPath(rawPath, cwd)) return null;
  const abs = normPath(rawPath, cwd);
  if (!abs || isUnsafeNetworkPath(abs)) return null;
  return scopedMemo('substFile', pathKey(abs), () => {
    try {
      const st = statSync(abs);
      if (!st.isFile() || st.size > MAX_SUBST_FILE_BYTES) return null;
      return { path: abs, text: readFileSync(abs, 'utf8').replace(/^﻿/, '') };
    } catch {
      return null;
    }
  });
}

/** A value that can be spliced into a command line as one token (e.g. a base64 payload, possibly line-wrapped). */
function asSpliceableToken(text) {
  const t = String(text ?? '').trim();
  if (!t) return null;
  if (/^[A-Za-z0-9+/=\r\n]+$/.test(t)) return t.replace(/\s+/g, '');
  if (/^[^\s"'`$;&|<>()\\]{1,4096}$/.test(t)) return t;
  return null;
}

/** Track `B=$(cat job.b64)`, `B=literal`, `$B = Get-Content job.b64 -Raw` so later `$B` uses can be resolved. */
function parseShellAssignment(seg, cwd) {
  const s = String(seg ?? '').trim();
  let m = SH_ASSIGN_RE.exec(s);
  if (m) {
    const rhs = m[2];
    const fm = SH_FILE_READ_EXPR_RE.exec(rhs);
    if (fm) {
      const file = readSubstitutedFile(fm[1] || fm[2], cwd);
      return { name: m[1], value: file ? file.text : null, file: file ? file.path : null };
    }
    if (/\$\(|`|\$[A-Za-z_{]/.test(rhs) && !/^'/.test(rhs)) return { name: m[1], value: null, file: null };
    return { name: m[1], value: rhs.replace(/^(["'])([\s\S]*)\1$/, '$2'), file: null };
  }
  m = PS_ASSIGN_RE.exec(s);
  if (m && !/^[=]/.test(m[2])) {
    const rhs = m[2].trim();
    const fm = PS_FILE_READ_EXPR_RE.exec(rhs);
    if (fm) {
      const file = readSubstitutedFile(fm[1] || fm[2], cwd);
      return { name: m[1], value: file ? file.text : null, file: file ? file.path : null };
    }
    const lit = /^(["'])([^"'`$]*)\1$/.exec(rhs);
    return { name: m[1], value: lit ? lit[2] : null, file: null };
  }
  return null;
}

/**
 * Resolve indirection that hides the real payload of a segment: `$(cat job.b64)` holding a single token, and
 * variables assigned earlier in the same command (`B=$(cat job.b64); powershell -ec "$B"`). File-backed values that
 * are code (multi-line) are rewritten as `$(cat <file>)` so the interpreter's code-from-file inspection reads them.
 */
function resolveSegmentIndirection(seg, cwd, shellVars) {
  let out = String(seg ?? '');
  out = out.replace(FILE_READ_SUBST_RE, (full, f1, f2) => {
    const file = readSubstitutedFile(f1 || f2, cwd);
    const tok = file ? asSpliceableToken(file.text) : null;
    return tok ?? full;
  });
  if (shellVars && shellVars.size > 0) {
    out = out.replace(/\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$(?:env:)?([A-Za-z_][A-Za-z0-9_]*)/g, (full, n1, n2) => {
      const v = shellVars.get(n1 || n2);
      if (!v) return full;
      if (v.value != null) {
        const tok = asSpliceableToken(v.value);
        if (tok) return tok;
      }
      if (v.file) return `$(cat ${quoteShellTokens([v.file])})`;
      if (v.value != null && !/[\r\n]/.test(v.value)) return v.value;
      return full;
    });
  }
  return out;
}

/**
 * Classify the raster inputs a PDF-building command or script embeds: `'oversized'` when a referenced (literal or glob)
 * image is larger than `maxSide` (or unreadable and over 4 MiB), `'small'` when every existing referenced image fits,
 * `'unknown'` when no existing image is referenced literally but oversized images sit in `cwd` or a direct subdirectory
 * (paths built at run time), and `'none'` otherwise.
 */
function assessEmbeddedRasterInputs(text, cwd, maxSide) {
  const s = String(text ?? '');
  let sawExisting = false;
  const isOversized = (abs) => {
    if (!abs || isUnsafeNetworkPath(abs) || !existsCached(abs)) return false;
    sawExisting = true;
    return probeWrapperMediaOversized(abs, maxSide);
  };
  for (const p of extractPathsFromText(s, { includeRelative: true, cwd })) {
    if (IMAGE_EXT_RE.test(p) && isOversized(normPath(p, cwd))) return 'oversized';
  }
  for (const g of extractMediaGlobTokens(s)) {
    if (!IMAGE_EXT_RE.test(g) || isNetworkUncPath(g)) continue;
    const dir = normPath(dirname(g) || '.', cwd);
    let entries = [];
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch { /* missing dir */ }
    let n = 0;
    for (const ent of entries) {
      if (n++ >= 256) break;
      if (ent.isFile() && IMAGE_EXT_RE.test(ent.name) && matchGlob(ent.name, basename(g)) && isOversized(join(dir, ent.name))) return 'oversized';
    }
  }
  if (sawExisting) return 'small';
  return findOversizedSiblingImages(cwd, maxSide).length > 0 ? 'unknown' : 'none';
}

export function checkCommand(
  rawCmd,
  config,
  {
    cwd = process.cwd(),
    ledger = null,
    depth = 0,
    seenRunners = null,
    runnerCtx = null,
    inBuildLifecycle = false,
    collectOut = null,
  } = {},
) {
  if (!config.blockDownscaleCommands || depth > 5) return null;
  const cmd = String(rawCmd ?? '');
  if (!cmd.trim()) return null;

  return withPathSafetyCache(() => {
    const visitedRunners = seenRunners || new Set();
    const rCtx = runnerCtx || createRunnerContext();

    const pipelines = splitShellPipelines(cmd);
    let effectiveCwd = cwd;
    let sawScopeCd = false;

    const isInEffectiveScope = (text) => {
      if (!Array.isArray(config.scope) || config.scope.length === 0) return true;
      if (sawScopeCd) return true;
      const paths = extractPathsFromText(text, { includeRelative: true, cwd: effectiveCwd });
      const hasVarPath = /\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\*\.[A-Za-z0-9]+/.test(text);
      return (
        paths.some((p) => isInScope(p, config)) ||
        (paths.length === 0 && hasVarPath && isInScope(join(effectiveCwd, '__probe__.png'), config))
      );
    };

    const priorNonVgStages = [];
    const shellVars = new Map();
    // Track same-command Hop 1 `image -> video` outputs (`ffmpeg -i big.png full.mp4 && ffmpeg -i full.mp4 -vf scale=1920:1080 mid.mp4`)
    const effectiveLedger = ledger
      ? { ...ledger, imageDerivedMedia: { ...(ledger.imageDerivedMedia || {}) } }
      : { imageDerivedMedia: {} };

    const recordInlineImageDerived = (segText, baseCwd) => {
      if (!/(?:^|[\s"'\\/])ffmpeg(?:\.exe)?(?:["'\s]|$)/i.test(segText)) return;
      const inDims = probeFfmpegInputDims(segText, baseCwd, cmd, effectiveLedger);
      if (!inDims.isImageInput) return;
      for (const outP of extractFfmpegOutputPaths(segText, baseCwd)) {
        if (VIDEO_EXT_RE.test(outP) && !isUnsafeNetworkPath(outP)) {
          effectiveLedger.imageDerivedMedia[pathKey(outP)] = {
            path: outP,
            sourceW: inDims.width,
            sourceH: inDims.height,
          };
        }
      }
    };

    for (const pipeline of pipelines) {
      const pipelineText = pipeline.join('\n');
      const pipelineInScope = isInEffectiveScope(pipelineText);
      const nonVgUpstream = [];

      for (const seg of pipeline) {
        try {
          // Track `cd <dir>` / `Set-Location [-Path] <dir>` / `Push-Location <dir>` across chained commands
          const targetDir = extractCdTarget(seg);
          if (targetDir) {
            if (!isNetworkUncPath(targetDir)) {
              effectiveCwd = normPath(targetDir, effectiveCwd);
              if (collectOut?.extraDirs) collectOut.extraDirs.push(effectiveCwd);
              if (Array.isArray(config.scope) && config.scope.length > 0 && isInScope(join(effectiveCwd, '__probe__.png'), config)) {
                sawScopeCd = true;
              }
            }
            continue;
          }

          // Payloads hidden behind `$(cat file)` or variables assigned earlier in the same command
          const resolvedSeg = resolveSegmentIndirection(seg, effectiveCwd, shellVars);
          const assignment = parseShellAssignment(seg, effectiveCwd);
          if (assignment) shellVars.set(assignment.name, assignment);
          if (resolvedSeg !== seg) {
            const resolvedHit = checkCommand(resolvedSeg, config, {
              cwd: effectiveCwd,
              ledger: effectiveLedger,
              depth: depth + 1,
              seenRunners: visitedRunners,
              runnerCtx: rCtx,
              inBuildLifecycle,
              collectOut,
            });
            if (resolvedHit) return resolvedHit;
          }
          if (PS_INVOKE_RE.test(resolvedSeg) && PS_ENC_DYNAMIC_ARG_RE.test(resolvedSeg)) {
            return {
              rule: 'uninspectable-command',
              reason:
                'PowerShell `-EncodedCommand` payload is built at run time (variable or command substitution), so visual-guard cannot inspect it. Pass the decoded script with `-File` or a literal `-Command` instead.',
            };
          }

          // Always inspect embedded command substitutions (`$(...)`, backticks, PowerShell `(...)`)
          // even inside `visual-guard ...` arguments (`visual-guard inspect $(ffmpeg ...)`), or `echo $(...)`
          const subs = extractCommandSubstitutions(seg);
          for (const subCmd of subs) {
            const subHit = checkCommand(subCmd, config, {
              cwd: effectiveCwd,
              ledger: effectiveLedger,
              depth: depth + 1,
              seenRunners: visitedRunners,
              runnerCtx: rCtx,
              inBuildLifecycle,
              collectOut,
            });
            if (subHit) return subHit;
          }

          // Decode and recursively inspect PowerShell encoded commands (`-ec`, `-en`, `/EncodedCommand`, quoted switches, Unicode dashes, `FromBase64String`)
          for (const decodedPs of extractPsEncodedCommands(seg)) {
            if (collectOut?.decodedPs) collectOut.decodedPs.push(decodedPs);
            const psHit = checkCommand(decodedPs, config, {
              cwd: effectiveCwd,
              ledger: effectiveLedger,
              depth: depth + 1,
              seenRunners: visitedRunners,
              runnerCtx: rCtx,
              inBuildLifecycle,
              collectOut,
            });
            if (psHit) return psHit;
          }

          // Expand project task runners (`npm run`, `npm -w`, `pnpm --filter`, `yarn workspace`, `bun run`, `node --run`, `make`, `uv run`)
          for (const runnerItem of expandTaskRunnerCommands(seg, effectiveCwd, rCtx)) {
            if (visitedRunners.has(runnerItem.id)) continue;
            if (rCtx.expandedCount >= rCtx.maxExpanded || Date.now() > rCtx.deadlineMs) {
              rCtx.truncated = true;
              break;
            }
            rCtx.expandedCount++;
            visitedRunners.add(runnerItem.id);
            if (collectOut?.expandedRunnerCmds) collectOut.expandedRunnerCmds.push(runnerItem.cmd);
            if (collectOut?.extraDirs && runnerItem.cwd) collectOut.extraDirs.push(runnerItem.cwd);
            const runnerHit = checkCommand(runnerItem.cmd, config, {
              cwd: runnerItem.cwd,
              ledger: effectiveLedger,
              depth: depth + 1,
              seenRunners: visitedRunners,
              runnerCtx: rCtx,
              inBuildLifecycle: inBuildLifecycle || Boolean(runnerItem.isBuildLifecycle),
              collectOut,
            });
            if (runnerHit) return runnerHit;
          }
          // A task-runner graph too large to inspect completely could hide a downscale step in its unexpanded
          // tail, so fail closed instead of silently allowing it.
          if (rCtx.truncated) {
            return {
              rule: 'uninspectable-command',
              reason:
                `Task-runner expansion exceeded inspection limits (${rCtx.maxExpanded} scripts or ${RUNNER_EXPAND_TIME_BUDGET_MS} ms), so visual-guard cannot verify that no step downscales media. Run the specific script or command directly.`,
            };
          }

          // Never block actual visual-guard invocations (after verifying their command substitutions are clean)
          if (isVisualGuardInvocationSegment(seg)) continue;

          const interpKind = classifyPipeInterpreter(seg);
          const stageInScope = pipelineInScope || isInEffectiveScope(seg);
          if (stageInScope) {
            const hit = checkSegmentRules(seg, effectiveCwd, cmd, config, { ledger: effectiveLedger });
            if (hit && !(inBuildLifecycle && hit.rule === 'no-downscale-qc-cmd' && isProductionAssetPipeline(seg, cmd, config))) {
              return hit;
            }

            // When upstream stages feed an interpreter stage via pipe or shell variable expansion, inspect together
            if (interpKind) {
              if (nonVgUpstream.length > 0) {
                const combinedPipe = `${nonVgUpstream.join('\n')}\n${seg}`;
                const pipedHit = checkSegmentRules(combinedPipe, effectiveCwd, cmd, config, { onlyRuntime: interpKind, ledger: effectiveLedger });
                if (pipedHit && !(inBuildLifecycle && pipedHit.rule === 'no-downscale-qc-cmd' && isProductionAssetPipeline(combinedPipe, cmd, config))) {
                  return pipedHit;
                }
              }
              const usesVarOrPipedVar =
                /\$[A-Za-z_{]|%[A-Za-z_][A-Za-z0-9_]*%/.test(seg) ||
                (nonVgUpstream.length > 0 && /\$[A-Za-z_{]|%[A-Za-z_][A-Za-z0-9_]*%/.test(nonVgUpstream.join('\n')));
              if (priorNonVgStages.length > 0 && usesVarOrPipedVar) {
                const combinedAll = `${priorNonVgStages.join('\n')}\n${nonVgUpstream.join('\n')}\n${seg}`;
                const varHit = checkSegmentRules(combinedAll, effectiveCwd, cmd, config, { onlyRuntime: interpKind, ledger: effectiveLedger });
                if (varHit && !(inBuildLifecycle && varHit.rule === 'no-downscale-qc-cmd' && isProductionAssetPipeline(combinedAll, cmd, config))) {
                  return varHit;
                }
              }
              // Inline script-file drop + immediate execution (`Set-Content s.py @'...'@; python s.py`)
              if (priorNonVgStages.length > 0) {
                const scriptM = seg.match(/(?:^|[\s"'\\/])([A-Za-z0-9_.-]+\.(?:py|pyw|mjs|cjs|js|ts|ps1|sh))(?=$|[\s"'])/i);
                if (scriptM) {
                  const scriptName = scriptM[1].toLowerCase();
                  const writerStages = priorNonVgStages.filter(
                    (st) =>
                      st.toLowerCase().includes(scriptName) &&
                      /(?:>|>>|\bSet-Content\b|\bOut-File\b|\bAdd-Content\b|\bTee-Object\b|\btee\b|\bWriteAllText\b)/i.test(st),
                  );
                  if (writerStages.length > 0) {
                    const combinedScript = `${writerStages.join('\n')}\n${seg}`;
                    const scriptHit = checkSegmentRules(combinedScript, effectiveCwd, cmd, config, { onlyRuntime: interpKind, ledger: effectiveLedger });
                    if (scriptHit) return scriptHit;
                  }
                }
              }
            }
          }

          // Inspect existing on-disk helper scripts AND their local import chains (`cat job.txt | python` reads stdin)
          const segForScripts = withPipedScriptFeed(seg, nonVgUpstream[nonVgUpstream.length - 1]);
          const diskMeta = extractExecutedLocalScripts(segForScripts, effectiveCwd, interpKind, { fullCmd: cmd, returnMeta: true });
          const diskScripts = diskMeta.scripts;
          for (const nested of diskMeta.nestedCommands) {
            const nestedHit = checkCommand(nested, config, {
              cwd: effectiveCwd,
              ledger: effectiveLedger,
              depth: depth + 1,
              seenRunners: visitedRunners,
              runnerCtx: rCtx,
              inBuildLifecycle,
              collectOut,
            });
            if (nestedHit) return nestedHit;
          }
          if (diskMeta.opaqueDynamic) {
            if (collectOut) collectOut.opaqueDynamic = true;
            if (isOpaqueCodeMediaTied(seg, diskScripts)) {
              return {
                rule: 'uninspectable-command',
                reason:
                  'This command runs code visual-guard cannot read as source (code assembled at run time with `exec`/`eval`, or compiled bytecode) alongside image-loading code, so it cannot verify that the code does not downscale media. Put the code in a script file and run that file directly.',
              };
            }
          }
          if (collectOut) {
            if (diskMeta.hasUnresolvedLocalImports) collectOut.hasUnresolvedLocalImports = true;
            if (collectOut.scripts && collectOut.seenScripts) {
              for (const sc of diskScripts) {
                const sk = pathKey(sc.path);
                if (!collectOut.seenScripts.has(sk)) {
                  collectOut.seenScripts.add(sk);
                  collectOut.scripts.push(sc);
                }
              }
            }
          }
          if (diskScripts.length > 0) {
            const allScriptContent = diskScripts.map((s) => s.content).join('\n');
            const anyScriptInScope = stageInScope || isInEffectiveScope(allScriptContent);
            const buildAssetExempt = inBuildLifecycle && isProductionAssetPipeline(seg, allScriptContent, config);
            for (const sc of diskScripts) {
              if (!anyScriptInScope && !isInEffectiveScope(sc.content)) continue;
              const prefixBin =
                sc.runtime === 'python' && !PYTHON_BIN_RE.test(seg)
                  ? 'python '
                  : sc.runtime === 'js' && !JS_RUNTIME_RE.test(seg)
                    ? 'node '
                    : '';
              const combinedDisk = `${prefixBin}${seg}\n${sc.content}`;
              const diskHit = checkSegmentRules(combinedDisk, effectiveCwd, `${cmd}\n${allScriptContent}`, config, {
                onlyRuntime: sc.runtime,
                ledger: effectiveLedger,
              });
              if (diskHit && !(buildAssetExempt && diskHit.rule === 'no-downscale-qc-cmd')) return diskHit;
              // For shell/PowerShell scripts, also check sub-commands inside the script (e.g. `ffmpeg`/`python` inside `.sh`/`.ps1`)
              if (sc.runtime === 'shell') {
                const nestedHit = checkCommand(sc.content, config, {
                  cwd: effectiveCwd,
                  ledger: effectiveLedger,
                  depth: depth + 1,
                  seenRunners: visitedRunners,
                  runnerCtx: rCtx,
                  inBuildLifecycle,
                  collectOut,
                });
                if (nestedHit) return nestedHit;
              }
            }
            // Combined check across imported modules of the same runtime (e.g. entrypoint imports helper module)
            if (diskScripts.length > 1 && anyScriptInScope) {
              const primaryRuntime = diskScripts[0].runtime;
              const prefixBin =
                primaryRuntime === 'python' && !PYTHON_BIN_RE.test(seg)
                  ? 'python '
                  : primaryRuntime === 'js' && !JS_RUNTIME_RE.test(seg)
                    ? 'node '
                    : '';
              const mergedHit = checkSegmentRules(`${prefixBin}${seg}\n${allScriptContent}`, effectiveCwd, `${cmd}\n${allScriptContent}`, config, {
                onlyRuntime: primaryRuntime,
                ledger: effectiveLedger,
              });
              if (mergedHit && !(buildAssetExempt && mergedHit.rule === 'no-downscale-qc-cmd')) return mergedHit;
            }
          }

          recordInlineImageDerived(seg, effectiveCwd);
        } catch {
          // Isolate unexpected per-segment errors so a malformed earlier segment NEVER disables checking later segments!
        }

        nonVgUpstream.push(seg);
      }

      if (nonVgUpstream.length > 0) {
        priorNonVgStages.push(...nonVgUpstream);
      }
    }

    return null;
  });
}

/**
 * Timestamp slack for "written after the command started". FAT, exFAT and some network shares store whole or even
 * seconds; elsewhere timestamps trail the clock by at most one timer tick, so a file stamped earlier than that existed
 * before the command.
 */
export function timestampSlackMs(mtimeMs) {
  return Math.trunc(mtimeMs) % 1000 === 0 ? 2000 : 100;
}

/**
 * Read-time lineage: an image (or a PDF embedding one) written while an earlier command of this session ran, where that
 * command could read oversized images, is treated as a downscaled proxy when it is strictly smaller than one of those
 * images and keeps its aspect ratio. Commands that visibly read media (or could not be fully inspected) match any
 * smaller shape, and a background command's window stays open after PostToolUse. When PostToolUse ran out of time before
 * sizing every image in the command's folders, `resolvePending` finishes that search now, and while it cannot, the read
 * is denied so it can be retried. This covers outputs written outside every scanned directory. Verified slice tiles and
 * the source images themselves are never matched.
 */
function checkMediaCommandLineage(n, ledger, config, probeFn, tileManifestFn, resolvePending) {
  const cmds = [ledger?.mediaCommands, ledger?.openMediaCommands].flatMap((l) => (Array.isArray(l) ? l : []));
  const isPdf = PDF_EXT_RE.test(n);
  if (cmds.length === 0 || (!IMAGE_EXT_RE.test(n) && !isPdf) || !safeExistsSync(n)) return null;
  let st;
  try {
    st = statSync(n);
  } catch {
    return null;
  }
  const before = timestampSlackMs(st.mtimeMs);
  const nk = pathKey(n);
  // A ctime with sub-second precision dates the file's last change exactly, so one before the command started shows the
  // command never touched it, however coarse its mtime is
  const ctimePrecise = Math.trunc(st.ctimeMs) % 1000 !== 0;
  // ctime counts as well: setting the mtime back with `utime` moves the ctime to the moment it happened
  const relevant = cmds.filter((c) => {
    if (!c || !Array.isArray(c.sources)) return false;
    // Listed unchanged by the command's pre-command snapshot: it existed before the command started
    const pre = c.preexisting?.[nk];
    if (Array.isArray(pre) && pre[0] === st.size && pre[1] === Math.trunc(st.mtimeMs)) return false;
    if (ctimePrecise && st.ctimeMs < (Number(c.startedAt) || 0) - 100) return false;
    const lo = (Number(c.startedAt) || 0) - before;
    const hi = c.endedAt === null ? Infinity : (Number(c.endedAt) || 0) + 2000;
    return (st.mtimeMs >= lo && st.mtimeMs <= hi) || (st.ctimeMs >= lo && st.ctimeMs <= hi);
  });
  if (relevant.length === 0 || tileManifestFn(n)) return null;
  let info;
  if (isPdf) {
    const pdf = probePdfImageWrapper(n);
    info = pdf?.hasRasterImage ? { width: pdf.width, height: pdf.height } : null;
  } else {
    info = probeFn(n);
  }
  if (!info || !info.width || !info.height) return null;
  const fits = (c, src) =>
    Boolean(src) &&
    typeof src.path === 'string' &&
    src.w > 0 &&
    src.h > 0 &&
    pathKey(src.path) !== nk &&
    info.width <= src.w &&
    info.height <= src.h &&
    info.width * info.height < src.w * src.h &&
    (c.strict || Math.abs(info.width / info.height - src.w / src.h) / (src.w / src.h) <= 0.02);
  const proxyOf = (src) => {
    const fixCmd = `visual-guard slice "${src.path}" --out "${join(dirname(src.path), '.visual-guard-tiles')}"${buildTileSizeFlags(config)}`;
    return {
      rule: 'downscaled-proxy-read',
      sourcePath: src.path,
      reason:
        `File "${basename(n)}" (${info.width}x${info.height}) was written while a command that read "${basename(src.path)}" (${src.w}x${src.h}) was running, so it is treated as a downscaled copy. ` +
        `Inspect the full-resolution original instead:\n  ${fixCmd}`,
    };
  };
  for (const c of relevant) {
    const src = c.sources.find((s) => fits(c, s));
    if (src) return proxyOf(src);
  }
  let unsized = 0;
  let unopened = '';
  for (const c of relevant) {
    if (!c.pending || typeof resolvePending !== 'function') continue;
    const res = resolvePending(c, n, (src) => fits(c, src));
    if (res?.source) return proxyOf(res.source);
    unsized += res?.remaining || 0;
    if (c.strict && typeof res?.unopened === 'string') unopened ||= res.unopened;
  }
  // A command that read images and a data file visual-guard cannot open: the original that file names stays unknown
  for (const c of relevant) if (c.strict && typeof c.unopenedData === 'string') unopened ||= c.unopenedData;
  if (unopened) {
    return {
      rule: 'downscaled-proxy-read',
      reason:
        `File "${basename(n)}" (${info.width}x${info.height}) was written while a command that read images was running, and that command also read ${unopened}, which visual-guard cannot open, so a larger original named there cannot be ruled out. ` +
        'Keep image lists in plain text, JSON, CSV, gzip, zip, SQLite or Parquet files, or inspect the originals with `visual-guard slice`.',
    };
  }
  if (unsized > 0) {
    return {
      rule: 'downscaled-proxy-read',
      transient: true,
      reason:
        `File "${basename(n)}" (${info.width}x${info.height}) was written while a command that read images was running, and ${unsized} of the images it could read have not been sized yet, so a larger original cannot be ruled out. ` +
        'Read the file again to continue the check, or inspect the originals with `visual-guard slice`.',
    };
  }
  return null;
}

/**
 * PreToolUse: Block reading downscaled contact sheets, oversized un-sliced images (>maxSide),
 * low-res video previews, or session-tainted downscaled proxy outputs when full 1:1 native inspection is required.
 */
export function checkReadFile(
  filePath,
  config,
  { probeFn = probeMedia, tileManifestFn = findManifestForTile, ledger = null, resolvePending = null } = {},
) {
  if (typeof filePath !== 'string' || !filePath.trim()) return null;
  if (isNetworkUncPath(filePath)) return null;
  const n = normPath(filePath);
  if (!n || isNetworkUncPath(n)) return null;
  const isPdf = PDF_EXT_RE.test(n);
  if (!MEDIA_EXT_RE.test(n) && !isPdf) return null;

  // Distinguish genuine remote SMB/UNC symlinks (skip to avoid 21s SMB hangs) from
  // adversarial deep symlink chains exceeding safety bounds (fail CLOSED for media reads!).
  const netSafety = inspectPathNetworkSafety(n, { maxHops: 32, maxSteps: 512 });
  if (netSafety.status === 'network') return null;
  if (netSafety.status === 'depth_exceeded') {
    return {
      rule: 'unsafe-deep-path-read',
      reason:
        `Reading media via an excessively deep path or symlink chain ("${basename(n)}") is blocked for safety. ` +
        `Access the file via a direct local path and slice with \`visual-guard slice\` if oversized.`,
    };
  }
  if (!isInScope(n, config)) return null;

  const base = basename(n);
  const sizeFlags = buildTileSizeFlags(config);
  const taintedProxies = ledger?.taintedProxies || {};
  const hashTaintedEntries = Object.values(taintedProxies).filter(
    (rec) => rec && typeof rec.sourcePath === 'string' && typeof rec.sha256 === 'string' && rec.sha256,
  );

  // Helper: check if `candidatePath` matches a session-tainted downscaled proxy output (by path OR identical SHA-256 copy).
  // Fast-path: NEVER hashes `candidatePath` unless a tainted proxy record actually has a hash matching candidate's byte size!
  const checkTainted = (candidatePath) => {
    if (Object.keys(taintedProxies).length === 0) return null;
    if (isUnsafeNetworkPath(candidatePath)) return null;
    const tk = pathKey(candidatePath);
    let tRec = taintedProxies[tk];
    let candSha = null;
    let candSize = null;
    const getCandSize = () => {
      if (candSize === null && safeExistsSync(candidatePath)) {
        try { candSize = statSync(candidatePath).size; } catch { candSize = -1; }
      }
      return candSize;
    };
    const getCandSha = () => {
      if (candSha === null && safeExistsSync(candidatePath)) {
        try { candSha = sha256File(candidatePath); } catch { candSha = ''; }
      }
      return candSha;
    };
    if (tRec && typeof tRec.sourcePath === 'string') {
      if (safeExistsSync(candidatePath) && tRec.sha256) {
        if (typeof tRec.size === 'number' && getCandSize() !== tRec.size) {
          tRec = null;
        } else if (getCandSha() !== tRec.sha256) {
          tRec = null;
        }
      }
    } else {
      tRec = null;
    }
    if (!tRec && hashTaintedEntries.length > 0 && safeExistsSync(candidatePath)) {
      const sz = getCandSize();
      const sizeMatches = hashTaintedEntries.filter(
        (rec) => pathKey(rec.sourcePath) !== tk && (rec.size == null || rec.size === sz),
      );
      if (sizeMatches.length > 0) {
        const sha = getCandSha();
        if (sha) {
          tRec = sizeMatches.find((rec) => rec.sha256 === sha) || null;
        }
      }
    }
    if (!tRec) return null;
    const isVidTainted = VIDEO_EXT_RE.test(tRec.sourcePath);
    const fixCmd = isVidTainted
      ? `visual-guard frames "${tRec.sourcePath}" --out "${join(dirname(tRec.sourcePath), '.visual-guard-frames')}"${sizeFlags}`
      : `visual-guard slice "${tRec.sourcePath}" --out "${join(dirname(tRec.sourcePath), '.visual-guard-tiles')}"${sizeFlags}`;
    return {
      rule: 'downscaled-proxy-read',
      sourcePath: tRec.sourcePath,
      reason:
        `File "${basename(candidatePath)}" (${tRec.outW}x${tRec.outH}) was downscaled from "${basename(tRec.sourcePath)}" (${tRec.sourceW}x${tRec.sourceH}) in this session. ` +
        `Do not inspect downscaled copies; inspect the full-resolution original instead:\n  ${fixCmd}`,
    };
  };

  // 0. Block reading a downscaled output (or image-laundered PDF) generated earlier in this session (O(1) map lookup)
  const directTainted = checkTainted(n);
  if (directTainted) return directTainted;
  const lineageHit = checkMediaCommandLineage(n, ledger, config, probeFn, tileManifestFn, resolvePending);
  if (lineageHit) return lineageHit;

  // 0.5. Block reading PDFs that embed oversized raster images (>maxSide) regardless of document fonts
  // or multi-page padding (fail-closed if scan cap exceeded), while allowing plain text PDFs and small <=maxSide image PDFs.
  if (isPdf) {
    if (config.blockOversizedReads && safeExistsSync(n)) {
      const pdfInfo = probePdfImageWrapper(n);
      if (pdfInfo && (pdfInfo.scanTruncated || (pdfInfo.hasRasterImage && Math.max(pdfInfo.width, pdfInfo.height) > config.maxSide))) {
        const dimNote = pdfInfo.scanTruncated
          ? `could not be fully scanned because ${describePdfScanTruncation(pdfInfo.truncatedReason)}`
          : `embeds an oversized raster image (${pdfInfo.width}x${pdfInfo.height} > maxSide ${config.maxSide}px)`;
        return {
          rule: 'oversized-pdf-image-read',
          reason:
            `PDF "${base}" ${dimNote}. ` +
            `Vision tools rasterize/downscale PDF pages; slice the original image into 1:1 tiles with \`visual-guard slice "<original>"${sizeFlags}\` instead.`,
        };
      }
    }
    return null;
  }

  // 1. Block known downscaled / contact-sheet / QC-grid filenames (basename ONLY — never directory names)
  if (config.blockContactSheetReads && CONTACT_SHEET_FILENAME_RE.test(base)) {
    return {
      rule: 'no-contact-sheet-read',
      reason:
        `Reading downscaled/contact-sheet file "${base}" for visual QC is blocked. Slice the original full-resolution file with: visual-guard slice "<original>" --out "<tilesDir>"${sizeFlags}`,
    };
  }

  // 2. Block reading 720p preview if paired 1080p master exists
  if (VIDEO_EXT_RE.test(n)) {
    const paired = findPairedMasterVideo(n);
    if (paired) {
      return {
        rule: 'read-master-not-preview',
        reason:
          `A 1080p master ("${basename(paired)}") exists next to "${base}". Inspect the native 1080p master or extract lossless 1:1 frames with \`visual-guard frames "${paired}" --out "<framesDir>"${sizeFlags}\` instead of the 720p preview.`,
      };
    }
  }

  // 3. Fast header dimension probe BEFORE scanning any manifest in the directory:
  // An oversized image (>maxSide) can NEVER be a valid 1:1 tile, so rejecting it here eliminates
  // planted-manifest PreToolUse DoS completely!
  const fileExists = safeExistsSync(n);
  const probedInfo = fileExists ? probeFn(n) : null;
  if (probedInfo && probedInfo.width > 0 && probedInfo.height > 0) {
    if (IMAGE_EXT_RE.test(n) && config.blockOversizedReads) {
      const longSide = Math.max(probedInfo.width, probedInfo.height);
      if (longSide > config.maxSide) {
        const suggestedOut = join(dirname(n), '.visual-guard-tiles');
        return {
          rule: 'oversized-image-read',
          reason:
            `Image "${base}" is ${probedInfo.width}x${probedInfo.height} (long edge ${longSide}px > maxSide ${config.maxSide}px). ` +
            `Vision tools silently downscale oversized images and hide 3-8px text clipping/border overflows. ` +
            `Slice into 1:1 native-pixel tiles first:\n  visual-guard slice "${n}" --out "${suggestedOut}"${sizeFlags}`,
        };
      }
    }
  }

  // 4. If this <=maxSide file is a verified 1:1 tile inside a visual-guard manifest AND its parent source is legitimate
  //    (NOT a contact sheet, NOT a low-res/preview video, NOT a tainted downscaled proxy), allow!
  const tileMembership = tileManifestFn(n);
  if (tileMembership) {
    const parentSrc = tileMembership.source;
    const parentPath = typeof parentSrc?.path === 'string' ? parentSrc.path : '';
    // Never launder a contact-sheet / downscaled filename through `visual-guard slice`!
    if (config.blockContactSheetReads && parentPath && CONTACT_SHEET_FILENAME_RE.test(basename(parentPath))) {
      return {
        rule: 'no-contact-sheet-read',
        reason:
          `Tile "${base}" comes from downscaled/contact-sheet source "${basename(parentPath)}". Slice the original full-resolution file instead: visual-guard slice "<original>" --out "<tilesDir>"${sizeFlags}`,
      };
    }
    // Never launder a low-resolution or paired-720p preview video through `visual-guard frames`!
    const parentIsVideo = Boolean(parentSrc && (parentSrc.sourceKind === 'video' || (parentPath && VIDEO_EXT_RE.test(parentPath))));
    if (parentIsVideo) {
      const paired = parentPath ? findPairedMasterVideo(parentPath) : null;
      if (paired) {
        return {
          rule: 'read-master-not-preview',
          reason:
            `Frame "${base}" was extracted from 720p preview "${basename(parentPath)}" while 1080p master "${basename(paired)}" exists. Extract 1:1 frames from the 1080p master instead:\n  visual-guard frames "${paired}" --out "<framesDir>"${sizeFlags}`,
        };
      }
      const sw = Number(parentSrc.width) || 0;
      const sh = Number(parentSrc.height) || 0;
      if (sw > 0 && sh > 0 && Math.min(sw, sh) < config.minVideoShortSide) {
        return {
          rule: 'lowres-video-read',
          reason:
            `Frame "${base}" was extracted from low-resolution video "${basename(parentPath)}" (${sw}x${sh}, short edge ${Math.min(sw, sh)}px < minVideoShortSide ${config.minVideoShortSide}px). Extract 1:1 frames from the native full-resolution video instead:\n  visual-guard frames "<native-video>" --out "<framesDir>"${sizeFlags}`,
        };
      }
    }
    if (parentPath) {
      const parentTainted = checkTainted(parentPath);
      if (parentTainted) return parentTainted;
    }

    const w = probedInfo?.width ?? tileMembership.tile.width;
    const h = probedInfo?.height ?? tileMembership.tile.height;
    if (w > 0 && h > 0 && Math.max(w, h) <= config.maxSide) {
      return null;
    }
  }

  // 5. Block low-resolution videos (< minVideoShortSide)
  if (probedInfo && probedInfo.width > 0 && probedInfo.height > 0 && VIDEO_EXT_RE.test(n)) {
    const shortSide = Math.min(probedInfo.width, probedInfo.height);
    if (shortSide < config.minVideoShortSide) {
      return {
        rule: 'lowres-video-read',
        reason:
          `Video "${base}" is ${probedInfo.width}x${probedInfo.height} (short edge ${shortSide}px < minVideoShortSide ${config.minVideoShortSide}px). ` +
          `Inspect the native full-resolution video or extract 1:1 frames with \`visual-guard frames "<native-video>" --out "<framesDir>"${sizeFlags}\` instead of a downscaled proxy.`,
      };
    }
  }

  return null;
}

/** PreToolUse: Block delegating downscaled/contact-sheet visual QC to subagents (clause-aware so code terms cannot bypass). */
export function checkSubagentPrompt(promptText, config, { cwd = process.cwd() } = {}) {
  if (!config.blockContactSheetReads) return null;
  const txt = String(promptText ?? '');
  if (!txt.trim()) return null;

  if (Array.isArray(config.scope) && config.scope.length > 0) {
    const paths = extractPathsFromText(txt, { includeRelative: true, cwd });
    if (paths.length > 0 && !paths.some((p) => isInScope(p, config))) return null;
  }

  const clauses = txt.split(/[\r\n.!?;]+/);
  for (const clause of clauses) {
    if (!clause.trim()) continue;
    const asksDownscaleQc =
      /(?:contact[_ -]?sheet|thumbnail\s*grid|montage|360p|480p|540p|downscal(?:e|ed)|축소\s*시트|접촉\s*시트|저해상도)/i.test(clause) &&
      /(?:visual\s*qc|\bqc\b|inspect|verify|review|check|audit|검수|확인|시청)/i.test(clause) &&
      /(?:\b(?:images?|videos?|screenshots?|frames?|renders?|ui|screens?|sheets?|grids?|visual|defects?|clipping|overflow)\b|이미지|영상|스크린샷|화면|시트|검수)/i.test(clause);

    if (!asksDownscaleQc) continue;

    // Code-dev terms only exempt pure software-engineering clauses that lack explicit visual QC intent
    if (CODE_DEV_CONTEXT_RE.test(clause) && !EXPLICIT_VISUAL_QC_INTENT_RE.test(clause)) {
      continue;
    }

    return {
      rule: 'no-downscale-subagent',
      reason:
        'Delegating downscaled or contact-sheet visual QC to a subagent is blocked. Slice with `visual-guard slice` / `visual-guard frames` and inspect 1:1 native-pixel tiles.',
    };
  }
  return null;
}

function verifyTileListCoversPlan(tiles, expectedPlan, label, tileKeyCache = null) {
  const remaining = new Map();
  for (const spec of expectedPlan) {
    remaining.set(`${spec.x0},${spec.y0},${spec.x1},${spec.y1}`, spec);
  }
  const usedPaths = new Set();
  for (const t of tiles) {
    let tk;
    if (tileKeyCache) {
      tk = tileKeyCache.get(t.path);
      if (tk === undefined) {
        tk = pathKey(t.path);
        tileKeyCache.set(t.path, tk);
      }
    } else {
      tk = pathKey(t.path);
    }
    if (!tk || usedPaths.has(tk)) continue;
    const coordKey = `${t.x0},${t.y0},${t.x1},${t.y1}`;
    const exp = remaining.get(coordKey);
    if (!exp) continue;
    if (Number(t.width) !== exp.width || Number(t.height) !== exp.height) continue;
    usedPaths.add(tk);
    remaining.delete(coordKey);
  }
  if (remaining.size > 0) {
    const covered = expectedPlan.length - remaining.size;
    return `Manifest tile plan for "${label}" is incomplete or tampered (covered ${covered}/${expectedPlan.length} planned 1:1 tiles). Re-slice and inspect all tiles.`;
  }
  return null;
}

/**
 * Verify coverage, tile-plan completeness, and freshness of a single manifest source against a
 * session's verified reads AND verify every tile exists on disk as a regular file with matching
 * SHA-256 and dimensions. Fail-closed on all per-source I/O errors (never throws EISDIR/EACCES).
 * Returns `{ ok, sourcePath, totalTiles, readCount, missingTiles, stale, reasons }`.
 */
export function verifySourceCoverage(
  sourceEntry,
  verifiedReads,
  {
    checkHash = true,
    checkTileFiles = true,
    manifest = null,
    config = null,
    probeFn = probeMedia,
    expectedSnapshot = null,
    hashCache = null,
    hashBudget = null,
  } = {},
) {
  if (!sourceEntry || typeof sourceEntry !== 'object' || typeof sourceEntry.path !== 'string') {
    return {
      ok: false,
      sourcePath: '',
      totalTiles: 0,
      readCount: 0,
      missingTiles: [],
      stale: true,
      reasons: ['Invalid manifest source entry'],
    };
  }

  const reasons = [];
  if (isUnsafeNetworkPath(sourceEntry.path)) {
    return {
      ok: false,
      sourcePath: sourceEntry.path,
      totalTiles: 0,
      readCount: 0,
      missingTiles: [],
      stale: true,
      reasons: ['Refused network/UNC source path in manifest'],
    };
  }
  const srcPath = normPath(sourceEntry.path);
  const srcBase = basename(srcPath);
  const sizeFlags = buildTileSizeFlags(config);
  const isImageExt = IMAGE_EXT_RE.test(srcPath);
  const isVideo = Boolean(
    !isImageExt &&
      (sourceEntry.sourceKind === 'video' ||
        typeof sourceEntry.frameCountExtracted === 'number' ||
        VIDEO_EXT_RE.test(srcPath)),
  );
  const resliceHint = isVideo
    ? `visual-guard frames "${srcPath}" --out "<framesDir>"${sizeFlags}`
    : `visual-guard slice "${srcPath}"${sizeFlags}`;
  const rawTiles = Array.isArray(sourceEntry.tiles) ? sourceEntry.tiles : null;
  const tileNetCache = new Map();
  const isTileUnsafe = (tp) => {
    let v = tileNetCache.get(tp);
    if (v === undefined) {
      v = isUnsafeNetworkPath(tp);
      tileNetCache.set(tp, v);
    }
    return v;
  };
  const tiles = rawTiles
    ? rawTiles.filter((t) => t && typeof t === 'object' && typeof t.path === 'string' && !isTileUnsafe(t.path))
    : [];
  const tileKeyCache = new Map();
  const getTileKey = (tp) => {
    let k = tileKeyCache.get(tp);
    if (k === undefined) {
      k = pathKey(tp);
      tileKeyCache.set(tp, k);
    }
    return k;
  };
  let stale = false;

  if (!safeExistsSync(srcPath)) {
    return {
      ok: false,
      sourcePath: srcPath,
      totalTiles: tiles.length,
      readCount: 0,
      missingTiles: tiles.map((t) => t.path),
      stale: true,
      reasons: [`Source file no longer exists on disk: ${srcBase}`],
    };
  }

  // Fail-closed `statSync` + `isFile()` check so adding a directory path to a manifest never throws EISDIR!
  let st;
  try {
    st = statSync(srcPath);
  } catch (err) {
    return {
      ok: false,
      sourcePath: srcPath,
      totalTiles: tiles.length,
      readCount: 0,
      missingTiles: tiles.map((t) => t.path),
      stale: true,
      reasons: [`Failed to inspect source "${srcBase}": ${err?.code || err?.message || 'stat error'}`],
    };
  }
  if (!st.isFile()) {
    return {
      ok: false,
      sourcePath: srcPath,
      totalTiles: tiles.length,
      readCount: 0,
      missingTiles: tiles.map((t) => t.path),
      stale: true,
      reasons: [`Manifest source "${srcBase}" is not a regular file (refusing directory/special path).`],
    };
  }

  // Freshness & integrity check: always verify SHA-256 for files <= 25 MiB, on size/mtime delta,
  // OR whenever the manifest's source SHA-256 differs from the registered snapshot (defeats spoofing sha256 on >25 MiB videos!).
  const snapshotShaMismatch = Boolean(
    expectedSnapshot &&
      typeof expectedSnapshot === 'object' &&
      expectedSnapshot.sha256 &&
      sourceEntry.sha256 &&
      expectedSnapshot.sha256 !== sourceEntry.sha256,
  );
  let sourceHashVerified = false;
  let sourceHashMismatch = false;
  if (sourceEntry.sha256 && checkHash) {
    if (!/^[0-9a-f]{64}$/i.test(String(sourceEntry.sha256))) {
      stale = true;
      sourceHashMismatch = true;
      reasons.push(`Manifest source "${srcBase}" has invalid SHA-256 format. Re-run \`${resliceHint}\` and inspect all 1:1 tiles.`);
    } else {
      const shouldHash =
        checkHash === 'strict' ||
        snapshotShaMismatch ||
        st.size <= MAX_ALWAYS_HASH_BYTES ||
        st.size !== sourceEntry.size ||
        Math.abs(st.mtimeMs - (sourceEntry.mtimeMs || 0)) > 1;
      if (shouldHash) {
        const hashed = hashFileWithBudget(srcPath, st, { hashCache, hashBudget });
        if (hashed.budgetExceeded) {
          stale = true;
          sourceHashMismatch = true;
          reasons.push(
            `Verification hash budget exceeded while checking large source "${srcBase}". Re-run \`${resliceHint}\` and inspect all 1:1 tiles.`,
          );
        } else if (hashed.error) {
          stale = true;
          sourceHashMismatch = true;
          reasons.push(
            `Failed to hash source "${srcBase}" (${hashed.error?.code || hashed.error?.message || 'read error'}). Re-run \`${resliceHint}\` and inspect all 1:1 tiles.`,
          );
        } else if (hashed.sha) {
          if (hashed.sha !== sourceEntry.sha256) {
            stale = true;
            sourceHashMismatch = true;
            reasons.push(
              `Source "${srcBase}" changed after slicing (or manifest SHA-256 was tampered; stale tiles). Re-run \`${resliceHint}\` and inspect the new 1:1 tiles.`,
            );
          } else {
            sourceHashVerified = true;
          }
        }
      }
    }
  }

  // Reject empty or malformed tile arrays (never pass `tiles: []` or `tiles: null`!)
  if (!rawTiles || tiles.length === 0) {
    reasons.push(
      `Manifest source "${srcBase}" has no valid 1:1 tiles. Re-run \`${resliceHint}\` and inspect all generated tiles.`,
    );
  } else if (rawTiles.length !== tiles.length) {
    reasons.push(`Manifest source "${srcBase}" contains invalid or tampered tile entries.`);
  }

  // Cross-check against registered snapshot (authoritative index or session ledger).
  // NEVER skip snapshot comparison when source sha256 was spoofed/unverified!
  if (expectedSnapshot && typeof expectedSnapshot === 'object') {
    if (expectedSnapshot.sha256 && !sourceEntry.sha256) {
      reasons.push(
        `Manifest source "${srcBase}" stripped its registered source SHA-256 checksum. Re-run \`${resliceHint}\` and inspect all tiles.`,
      );
    }
    if (expectedSnapshot.authoritative && snapshotShaMismatch) {
      reasons.push(
        `Manifest source "${srcBase}" SHA-256 does not match the registered visual-guard manifest snapshot. Re-run \`${resliceHint}\` and inspect all tiles.`,
      );
    }
    const sameSrcSnap =
      expectedSnapshot.authoritative ||
      sourceHashMismatch ||
      !expectedSnapshot.sha256 ||
      !sourceEntry.sha256 ||
      expectedSnapshot.sha256 === sourceEntry.sha256 ||
      !sourceHashVerified;
    if (sameSrcSnap) {
      if (
        typeof expectedSnapshot.frameCountExtracted === 'number' &&
        (typeof sourceEntry.frameCountExtracted !== 'number' ||
          sourceEntry.frameCountExtracted < expectedSnapshot.frameCountExtracted)
      ) {
        reasons.push(
          `Manifest video source "${srcBase}" modified or removed frameCountExtracted (found ${sourceEntry.frameCountExtracted}, expected ${expectedSnapshot.frameCountExtracted}). Re-run \`${resliceHint}\` and inspect all frames.`,
        );
      }
      if (expectedSnapshot.tiled === true && sourceEntry.tiled !== true) {
        reasons.push(
          `Manifest video source "${srcBase}" altered its tiled flag after extraction. Re-run \`${resliceHint}\` and inspect all tiles.`,
        );
      }
      if (
        typeof expectedSnapshot.cropWidth === 'number' &&
        typeof expectedSnapshot.cropHeight === 'number' &&
        (Number(sourceEntry.cropWidth) !== expectedSnapshot.cropWidth ||
          Number(sourceEntry.cropHeight) !== expectedSnapshot.cropHeight)
      ) {
        reasons.push(
          `Manifest video source "${srcBase}" altered crop dimensions (${sourceEntry.cropWidth}x${sourceEntry.cropHeight}, expected ${expectedSnapshot.cropWidth}x${expectedSnapshot.cropHeight}).`,
        );
      }
      const currentTileKeys = new Set(tiles.map((t) => getTileKey(t.path)));
      if (typeof expectedSnapshot.tileCount === 'number' && tiles.length < expectedSnapshot.tileCount) {
        reasons.push(
          `Manifest source "${srcBase}" lost required tiles after registration (found ${tiles.length}, expected at least ${expectedSnapshot.tileCount}). Re-run \`${resliceHint}\` and inspect all tiles.`,
        );
      } else if (Array.isArray(expectedSnapshot.tileKeys) && expectedSnapshot.tileKeys.some((tk) => tk && !currentTileKeys.has(tk))) {
        reasons.push(
          `Manifest source "${srcBase}" was modified to drop registered 1:1 tile entries. Re-run \`${resliceHint}\` and inspect all tiles.`,
        );
      }
    }
  }

  // Recompute expected 1:1 tile plan from actual measured source dimensions and manifest/config parameters!
  // Never allow an image file (`.png`, `.jpg`, etc.) to spoof `sourceKind: "video"` to bypass image tile-plan checks!
  const rawMaxSide = sourceEntry.tileMaxSide ?? manifest?.maxSide;
  const rawOverlap = sourceEntry.tileOverlap ?? manifest?.overlap;
  const effMaxSide =
    typeof rawMaxSide === 'number' && Number.isFinite(rawMaxSide)
      ? Math.trunc(rawMaxSide)
      : (config?.tileMaxSide ?? DEFAULT_CONFIG.tileMaxSide);
  const effOverlap =
    typeof rawOverlap === 'number' && Number.isFinite(rawOverlap)
      ? Math.trunc(rawOverlap)
      : (config?.tileOverlap ?? DEFAULT_CONFIG.tileOverlap);
  const paramsValid = effMaxSide >= 64 && effMaxSide <= 4096 && effOverlap >= 0 && effOverlap < effMaxSide;

  if (!paramsValid) {
    reasons.push(`Manifest tile parameters for "${srcBase}" are invalid (maxSide=${rawMaxSide}, overlap=${rawOverlap}).`);
  } else if (!isVideo && tiles.length > 0) {
    let probed = null;
    try {
      probed = probeFn(srcPath);
    } catch {
      probed = null;
    }
    if (!probed || !probed.width || !probed.height) {
      reasons.push(`Unable to probe dimensions of source image "${srcBase}".`);
    } else {
      const actualW = probed.width;
      const actualH = probed.height;
      if (
        (typeof sourceEntry.width === 'number' && sourceEntry.width !== actualW) ||
        (typeof sourceEntry.height === 'number' && sourceEntry.height !== actualH)
      ) {
        reasons.push(
          `Manifest dimensions (${sourceEntry.width}x${sourceEntry.height}) for "${srcBase}" do not match source image on disk (${actualW}x${actualH}).`,
        );
      } else if (config && effMaxSide > config.maxSide && Math.max(actualW, actualH) > config.maxSide) {
        reasons.push(
          `Manifest maxSide (${effMaxSide}px) for "${srcBase}" exceeds guard config.maxSide (${config.maxSide}px). Re-slice with \`${resliceHint}\`.`,
        );
      } else {
        try {
          const expectedPlan = planTiles(actualW, actualH, { maxSide: effMaxSide, overlap: effOverlap });
          const planErr = verifyTileListCoversPlan(tiles, expectedPlan, srcBase, tileKeyCache);
          if (planErr) reasons.push(planErr);
        } catch (err) {
          reasons.push(`Failed to validate tile plan for "${srcBase}": ${err?.message || 'invalid plan'}`);
        }
      }
    }
  } else if (isVideo && tiles.length > 0) {
    // Validate video source quality and frame-tile plan completeness (bounded against adversarial 1e9 cropWidth OOM!)
    let probedVid = null;
    try {
      probedVid = probeFn(srcPath);
    } catch {
      probedVid = null;
    }
    if (probedVid && probedVid.width > 0 && probedVid.height > 0 && config) {
      if (Math.min(probedVid.width, probedVid.height) < config.minVideoShortSide) {
        reasons.push(
          `Manifest video source "${srcBase}" is low-resolution (${probedVid.width}x${probedVid.height} < minVideoShortSide ${config.minVideoShortSide}px).`,
        );
      }
    }
    if (sourceEntry.tiled === true && typeof sourceEntry.frameCountExtracted !== 'number') {
      reasons.push(
        `Manifest tiled video source "${srcBase}" is missing required frameCountExtracted metadata. Re-run \`${resliceHint}\`.`,
      );
    }
    if (typeof sourceEntry.frameCountExtracted === 'number') {
      const frameTiles = tiles.filter((t) => t.kind !== 'ref');
      if (sourceEntry.frameCountExtracted < 1 || frameTiles.length === 0) {
        reasons.push(`Manifest video source "${srcBase}" has no extracted frames.`);
      } else if (sourceEntry.tiled === true) {
        const hasCropW = sourceEntry.cropWidth !== undefined && sourceEntry.cropWidth !== null;
        const hasCropH = sourceEntry.cropHeight !== undefined && sourceEntry.cropHeight !== null;
        const rawCropW = hasCropW ? Number(sourceEntry.cropWidth) : null;
        const rawCropH = hasCropH ? Number(sourceEntry.cropHeight) : null;
        const frameW = hasCropW ? rawCropW : (Number(probedVid?.width) || Number(sourceEntry.width) || 0);
        const frameH = hasCropH ? rawCropH : (Number(probedVid?.height) || Number(sourceEntry.height) || 0);

        let cropInvalid = false;
        if (!Number.isSafeInteger(frameW) || !Number.isSafeInteger(frameH) || frameW < 1 || frameH < 1 || frameW > 65536 || frameH > 65536) {
          cropInvalid = true;
          reasons.push(`Manifest video source "${srcBase}" has invalid or out-of-range crop dimensions (${sourceEntry.cropWidth}x${sourceEntry.cropHeight}).`);
        } else if (probedVid && probedVid.width > 0 && probedVid.height > 0) {
          if (frameW > probedVid.width || frameH > probedVid.height) {
            cropInvalid = true;
            reasons.push(
              `Manifest video crop dimensions (${frameW}x${frameH}) for "${srcBase}" exceed actual video dimensions (${probedVid.width}x${probedVid.height}).`,
            );
          } else if (Array.isArray(sourceEntry.box) && sourceEntry.box.length === 4) {
            const [bx0, by0, bx1, by1] = sourceEntry.box.map(Number);
            if (
              !Number.isSafeInteger(bx0) || !Number.isSafeInteger(by0) || !Number.isSafeInteger(bx1) || !Number.isSafeInteger(by1) ||
              bx0 < 0 || by0 < 0 || bx1 <= bx0 || by1 <= by0 || bx1 > probedVid.width || by1 > probedVid.height ||
              bx1 - bx0 !== frameW || by1 - by0 !== frameH
            ) {
              cropInvalid = true;
              reasons.push(`Manifest video crop box for "${srcBase}" is invalid or tampered.`);
            }
          } else if ((hasCropW && frameW !== probedVid.width) || (hasCropH && frameH !== probedVid.height)) {
            cropInvalid = true;
            reasons.push(
              `Manifest video crop dimensions (${frameW}x${frameH}) for "${srcBase}" do not match unboxed video dimensions (${probedVid.width}x${probedVid.height}).`,
            );
          }
        }

        if (!cropInvalid) {
          if (config && effMaxSide > config.maxSide && Math.max(frameW, frameH) > config.maxSide) {
            reasons.push(
              `Manifest maxSide (${effMaxSide}px) for video "${srcBase}" exceeds guard config.maxSide (${config.maxSide}px).`,
            );
          } else if (frameW > 0 && frameH > 0) {
            const byFrame = new Map();
            for (const ft of frameTiles) {
              const fk = typeof ft.frameSource === 'string' && ft.frameSource ? ft.frameSource : '__default__';
              if (!byFrame.has(fk)) byFrame.set(fk, []);
              byFrame.get(fk).push(ft);
            }
            if (byFrame.size < sourceEntry.frameCountExtracted) {
              reasons.push(
                `Manifest video source "${srcBase}" is missing extracted frames (${byFrame.size}/${sourceEntry.frameCountExtracted}).`,
              );
            } else {
              try {
                const expectedFramePlan = planTiles(frameW, frameH, { maxSide: effMaxSide, overlap: effOverlap });
                for (const [fk, fTiles] of byFrame.entries()) {
                  const fErr = verifyTileListCoversPlan(fTiles, expectedFramePlan, `${srcBase} (${fk})`, tileKeyCache);
                  if (fErr) {
                    reasons.push(fErr);
                    break;
                  }
                }
              } catch (err) {
                reasons.push(`Failed to validate video tile plan for "${srcBase}": ${err?.message || 'invalid plan'}`);
              }
            }
          }
        }
      } else if (frameTiles.length < sourceEntry.frameCountExtracted) {
        reasons.push(
          `Manifest video source "${srcBase}" is missing extracted frames (${frameTiles.length}/${sourceEntry.frameCountExtracted}).`,
        );
      }
    }
  }

  const missingTiles = [];
  const missingOnDisk = [];
  const corruptedOnDisk = [];
  let readCount = 0;
  let hashBudgetExceeded = false;
  const localHashCache = hashCache || new Map();
  const tileDiskCache = new Map(); // tilePath -> { missing, corrupted, stat, info }

  for (const t of tiles) {
    let diskOk = true;
    if (checkTileFiles) {
      let cached = tileDiskCache.get(t.path);
      if (!cached) {
        if (!safeExistsSync(t.path)) {
          cached = { missing: true, corrupted: false, stat: null, info: null };
        } else {
          let tileStat = null;
          try { tileStat = statSync(t.path); } catch { tileStat = null; }
          if (!tileStat || !tileStat.isFile() || tileStat.size > MAX_TILE_HASH_BYTES) {
            cached = { missing: false, corrupted: true, stat: tileStat, info: null };
          } else {
            cached = { missing: false, corrupted: false, stat: tileStat, info: undefined };
          }
        }
        tileDiskCache.set(t.path, cached);
      }
      if (cached.missing) {
        diskOk = false;
        missingOnDisk.push(t.path);
      } else if (cached.corrupted) {
        // Defeats 600x duplicated 2 GiB tile hash-bomb DoS in O(1) without redundant stat/lstat/hashing!
        diskOk = false;
        stale = true;
        corruptedOnDisk.push(t.path);
      } else {
        // Check lightweight image header/dimensions BEFORE hashing file bytes
        if (typeof t.width === 'number' && typeof t.height === 'number' && t.width > 0 && t.height > 0) {
          if (cached.info === undefined) cached.info = probeImage(t.path);
          if (!cached.info || cached.info.width !== t.width || cached.info.height !== t.height) {
            diskOk = false;
            stale = true;
            corruptedOnDisk.push(t.path);
          }
        }
        if (diskOk && t.sha256 && checkHash) {
          const hashed = hashFileWithBudget(t.path, cached.stat, { hashCache: localHashCache, hashBudget });
          if (hashed.budgetExceeded) {
            hashBudgetExceeded = true;
            diskOk = false;
            stale = true;
            corruptedOnDisk.push(t.path);
            break;
          }
          if (!hashed.sha || hashed.sha !== t.sha256) {
            diskOk = false;
            stale = true;
            corruptedOnDisk.push(t.path);
          }
        }
      }
    }

    const tk = getTileKey(t.path);
    const rec = verifiedReads?.[tk];
    const hashMatches = t.sha256 ? Boolean(rec && rec.sha256 && rec.sha256 === t.sha256) : true;
    const tileValid = Boolean(diskOk && rec && rec.nativeOk && hashMatches);
    if (tileValid) {
      readCount++;
    } else {
      missingTiles.push(t.path);
    }
  }

  if (hashBudgetExceeded) {
    reasons.push(
      `Verification hash budget exceeded while checking manifest tiles for "${srcBase}" (suspected oversized/duplicated tile hash bomb). Re-run \`${resliceHint}\` and inspect standard 1:1 tiles.`,
    );
  }

  if (missingOnDisk.length > 0) {
    const sample = missingOnDisk.slice(0, 4).map((p) => basename(p)).join(', ');
    const more = missingOnDisk.length > 4 ? ` (+${missingOnDisk.length - 4} more)` : '';
    reasons.push(
      `Missing ${missingOnDisk.length}/${tiles.length} tile file(s) on disk for "${srcBase}": ${sample}${more}`,
    );
  }
  if (corruptedOnDisk.length > 0) {
    const sample = corruptedOnDisk.slice(0, 4).map((p) => basename(p)).join(', ');
    const more = corruptedOnDisk.length > 4 ? ` (+${corruptedOnDisk.length - 4} more)` : '';
    reasons.push(
      `Modified/corrupted tile file(s) on disk for "${srcBase}": ${sample}${more}`,
    );
  }

  const unreadOnly = missingTiles.filter((p) => !missingOnDisk.includes(p) && !corruptedOnDisk.includes(p));
  if (unreadOnly.length > 0) {
    const sample = unreadOnly.slice(0, 4).map((p) => basename(p)).join(', ');
    const more = unreadOnly.length > 4 ? ` (+${unreadOnly.length - 4} more)` : '';
    reasons.push(
      `Incomplete 1:1 tile coverage for "${srcBase}": read ${readCount}/${tiles.length} tiles. Missing: ${sample}${more}`,
    );
  }

  return {
    ok: reasons.length === 0,
    sourcePath: srcPath,
    totalTiles: tiles.length,
    readCount,
    missingTiles,
    stale,
    reasons,
  };
}

export function verifyManifestFile(
  manifestPath,
  verifiedReads,
  { config = null, expectedSnapshots = null, expectedManifestSha256 = null } = {},
) {
  if (isUnsafeNetworkPath(manifestPath)) {
    throw new Error(`Refusing to verify network/device manifest path: ${manifestPath}`);
  }
  const abs = normPath(manifestPath);
  const target = safeExistsSync(abs) && statSync(abs).isDirectory() ? join(abs, MANIFEST_FILENAME) : abs;
  if (!safeExistsSync(target)) {
    throw new Error(`Manifest not found: ${target}`);
  }
  const rawBuf = readFileSync(target);
  const curManifestSha = createHash('sha256').update(rawBuf).digest('hex');
  const data = JSON.parse(rawBuf.toString('utf8'));
  if (!data || typeof data !== 'object' || !Array.isArray(data.sources) || data.sources.length === 0) {
    throw new Error(`Invalid or empty manifest JSON at ${target}`);
  }

  // Consult the authoritative stateDir manifest index first (captures pre-tamper state even for `frames ... && node -e`),
  // falling back to session-ledger snapshots when the manifest is unregistered in this stateDir.
  const indexEntry = config?.stateDir ? findLatestIndexEntryForManifest(target, config.stateDir) : null;
  const authoritative = Boolean(indexEntry);
  const activeSnaps = indexEntry?.sourceSnapshots || expectedSnapshots || null;
  const refManifestSha = indexEntry?.manifestSha256 || expectedManifestSha256 || null;
  const manifestTampered = Boolean(refManifestSha && curManifestSha !== refManifestSha);

  const sharedHashCache = new Map();
  const sharedHashBudget = createHashBudget();
  const results = data.sources.map((s) => {
    const sk = s && typeof s === 'object' && typeof s.path === 'string' && !isUnsafeNetworkPath(s.path) ? pathKey(s.path) : '';
    const snap = sk && activeSnaps && activeSnaps[sk] ? { ...activeSnaps[sk], authoritative } : null;
    const cov = verifySourceCoverage(s, verifiedReads, {
      manifest: data,
      config,
      expectedSnapshot: snap,
      hashCache: sharedHashCache,
      hashBudget: sharedHashBudget,
    });
    if (manifestTampered) {
      cov.ok = false;
      cov.reasons = [
        `Manifest "${basename(dirname(target))}/${MANIFEST_FILENAME}" was modified after generation by visual-guard. Re-slice / re-extract and inspect all 1:1 tiles.`,
        ...cov.reasons,
      ];
    }
    return cov;
  });

  // Also detect if an entire source entry was removed from the registered manifest
  if (activeSnaps) {
    const presentKeys = new Set(
      data.sources
        .filter((s) => s && typeof s === 'object' && typeof s.path === 'string' && !isUnsafeNetworkPath(s.path))
        .map((s) => pathKey(s.path)),
    );
    const missingSourceKeys = Object.keys(activeSnaps).filter((sk) => sk && !presentKeys.has(sk));
    if (missingSourceKeys.length > 0 && results.length > 0) {
      results[0].ok = false;
      results[0].reasons.push(
        `Manifest dropped ${missingSourceKeys.length} registered source(s) after generation. Re-slice / re-extract and inspect all 1:1 tiles.`,
      );
    }
  }

  return {
    manifestPath: target,
    ok: results.every((r) => r.ok),
    stale: results.some((r) => r.stale),
    sources: results,
  };
}

/**
 * Stop Hook Gate:
 * Block final replies that claim visual QC passed or embed local media without 100% fresh 1:1 inspection.
 */
export function evaluateStopGate({
  replyText,
  turnRepliesText = '',
  ledger,
  config,
  cwd = process.cwd(),
  probeFn = probeMedia,
}) {
  if (!config.enforceStopGate) return { block: false, reasons: [], verifiedManifestKeys: [], verifiedSources: [] };

  const text = String(replyText ?? '');
  const turnText = String(turnRepliesText ?? '');
  const combinedTurnText = turnText && turnText !== text ? `${turnText}\n${text}` : text;
  const reasons = [];
  const verified = ledger?.verified || {};
  const completedManifests = ledger?.completedManifests || {};
  const completedSources = ledger?.completedSources || {};
  const blockedMedia = ledger?.blockedMedia || {};
  const taintedProxies = ledger?.taintedProxies || {};
  const blockedEntries = Object.entries(blockedMedia);
  const claimsDone = claimsVisualQcDone(combinedTurnText, { hasBlockedMedia: blockedEntries.length > 0 });
  const replyMedia = extractPathsFromText(combinedTurnText, { includeRelative: true, cwd, includePdf: true }).filter((p) => isInScope(p, config));
  const hasEmbed = hasLocalMediaEmbed(combinedTurnText, config, cwd);

  // 1. Explicit admission of downscaled / contact-sheet QC -> block (negation & code-dev aware, across current turn replies)
  if (hasDownscaleQcClaim(combinedTurnText)) {
    reasons.push(
      'Reply states visual inspection used a downscaled proxy or contact sheet. Inspect 1:1 native-pixel tiles (`visual-guard slice` / `visual-guard frames`) before signing off.',
    );
  }

  // 2. State-driven Stop invariant:
  // Enforce coverage & blocked-media verification REGARDLESS of sign-off wording whenever:
  // (a) an uncompleted 1:1 manifest exists,
  // (b) a previously completed manifest's source file was modified on disk (stale after re-capture!),
  // (c) a downscaled proxy was created in this session, OR
  // (d) the reply cites a previously blocked media file.
  const sizeFlags = buildTileSizeFlags(config);
  const checkedSources = new Set();
  const activeManifests = Object.keys(ledger?.manifests || {});
  const sharedHashCache = new Map();
  const sharedHashBudget = createHashBudget();

  const hasPendingManifests = activeManifests.some((mKey) => {
    const entry = ledger.manifests[mKey];
    const doneAt = Number(completedManifests[mKey]) || 0;
    const regAt = Number(entry?.registeredAt) || 0;
    return !(doneAt > 0 && doneAt >= regAt);
  });

  // Check if ANY previously completed source was modified (re-captured) on disk,
  // even when the tile directory or manifest JSON was deleted afterward!
  // Collect the latest completed snapshot per source key from completedSources, session manifests,
  // authoritative stateDir index, and live manifests on disk.
  const latestCompletedSnapBySource = new Map();
  const recordCompletedSnap = (sk, snap, ts) => {
    if (!sk || !snap || typeof snap.path !== 'string' || !snap.path.trim()) return;
    const prev = latestCompletedSnapBySource.get(sk);
    if (!prev || ts >= prev.ts) {
      latestCompletedSnapBySource.set(sk, {
        ts,
        path: snap.path,
        sha256: typeof snap.sha256 === 'string' && snap.sha256 ? snap.sha256 : null,
        size: typeof snap.size === 'number' ? snap.size : null,
        mtimeMs: typeof snap.mtimeMs === 'number' ? snap.mtimeMs : null,
        sourceKind: snap.sourceKind || (VIDEO_EXT_RE.test(snap.path) ? 'video' : 'image'),
      });
    }
  };

  for (const [sk, cs] of Object.entries(completedSources)) {
    if (cs && typeof cs === 'object' && typeof cs.path === 'string' && cs.path) {
      recordCompletedSnap(sk, cs, Number(cs.completedAt) || 0);
    }
  }
  for (const mKey of activeManifests) {
    const entry = ledger.manifests[mKey];
    const doneAt = Number(completedManifests[mKey]) || 0;
    const regAt = Number(entry?.registeredAt) || 0;
    if (!(doneAt > 0 && doneAt >= regAt)) continue;
    const mPath = typeof entry?.manifestPath === 'string' ? entry.manifestPath : mKey;
    const idxEntry = !isUnsafeNetworkPath(mPath) ? findLatestIndexEntryForManifest(mPath, config.stateDir) : null;
    const snaps =
      (entry?.sourceSnapshots && typeof entry.sourceSnapshots === 'object' ? entry.sourceSnapshots : null) ||
      (idxEntry?.sourceSnapshots && typeof idxEntry.sourceSnapshots === 'object' ? idxEntry.sourceSnapshots : null);
    if (snaps) {
      for (const [sk, snap] of Object.entries(snaps)) {
        if (snap && typeof snap === 'object' && typeof snap.path === 'string') {
          recordCompletedSnap(sk, snap, doneAt);
        }
      }
    }
    if (mPath && !isUnsafeNetworkPath(mPath) && safeExistsSync(mPath)) {
      let mData = null;
      try { mData = JSON.parse(readFileSync(mPath, 'utf8')); } catch { mData = null; }
      if (mData && mData.schemaVersion === 1 && Array.isArray(mData.sources)) {
        for (const src of mData.sources) {
          if (src && typeof src.path === 'string' && !isUnsafeNetworkPath(src.path)) {
            recordCompletedSnap(pathKey(src.path), src, doneAt);
          }
        }
      }
    }
  }

  const staleCompletedSources = new Map(); // sk -> { path, sourceKind }
  for (const [sk, snap] of latestCompletedSnapBySource.entries()) {
    if (!snap.path || isUnsafeNetworkPath(snap.path) || !safeExistsSync(snap.path)) continue; // Source deleted -> post-QC cleanup allowed
    if (!isInScope(snap.path, config)) continue;
    let st;
    try { st = statSync(snap.path); } catch { continue; }
    if (!st.isFile()) continue;
    let changed = false;
    if (typeof snap.size === 'number' && st.size !== snap.size) {
      changed = true;
    } else if (snap.sha256 && st.size <= MAX_ALWAYS_HASH_BYTES) {
      const hr = hashFileWithBudget(snap.path, st, { hashCache: sharedHashCache, hashBudget: sharedHashBudget });
      if (hr.budgetExceeded || (hr.sha && hr.sha !== snap.sha256)) changed = true;
    } else if (typeof snap.mtimeMs === 'number' && Math.abs(Math.floor(st.mtimeMs) - Math.floor(snap.mtimeMs)) > 2000) {
      changed = true;
    }
    if (changed) {
      staleCompletedSources.set(sk, { path: snap.path, sourceKind: snap.sourceKind });
    }
  }

  const hasStaleCompletedManifest = !hasPendingManifests && staleCompletedSources.size > 0;

  const hasTaintedActivity = Object.keys(taintedProxies).length > 0;
  // A reply cites a blocked file when it names it outside clauses that honestly report the inspection as blocked or
  // pending ("I couldn't open big.png; it needs slicing first.") or ask what to do next.
  const hasBlockedMediaMention =
    blockedEntries.length > 0 && citesBlockedMediaOutsideHonestClauses(combinedTurnText, blockedEntries, cwd);

  const enforceSessionChecks =
    claimsDone ||
    (blockedEntries.length > 0 && blockedSessionReplyNeedsChecks(combinedTurnText)) ||
    hasEmbed ||
    hasPendingManifests ||
    hasStaleCompletedManifest ||
    hasTaintedActivity ||
    hasBlockedMediaMention;
  const uncompletedBrokenManifests = [];
  const droppedManifestEntries = [];
  const liveManifestKeys = new Set();
  const verifiedSourcesList = [];
  const verifiedQualifiedSources = []; // High-res (>maxSide) image or native (>=minVideoShortSide) video sources
  const verifiedQualifiedVideoSources = []; // Native (>=minVideoShortSide) video sources only

  const recordQualifiedSource = (src, covTs) => {
    if (!src || typeof src.path !== 'string') return;
    if (CONTACT_SHEET_FILENAME_RE.test(basename(src.path))) return;
    const isVid = src.sourceKind === 'video' || VIDEO_EXT_RE.test(src.path);
    const w = Number(src.width) || 0;
    const h = Number(src.height) || 0;
    if (isVid) {
      if (findPairedMasterVideo(src.path)) return;
      let shortSide = w > 0 && h > 0 ? Math.min(w, h) : 0;
      if (shortSide === 0 && safeExistsSync(src.path)) {
        let pi = null;
        try { pi = probeFn(src.path); } catch { pi = null; }
        if (pi && pi.width > 0 && pi.height > 0) shortSide = Math.min(pi.width, pi.height);
      }
      if (shortSide >= config.minVideoShortSide) {
        verifiedQualifiedVideoSources.push(covTs);
        verifiedQualifiedSources.push(covTs);
      }
      return;
    }
    let longSide = w > 0 && h > 0 ? Math.max(w, h) : 0;
    if (longSide === 0 && safeExistsSync(src.path)) {
      let pi = null;
      try { pi = probeFn(src.path); } catch { pi = null; }
      if (pi && pi.width > 0 && pi.height > 0) longSide = Math.max(pi.width, pi.height);
    }
    // Small images <= maxSide (e.g. 120x40 logo.png) never needed slicing and cannot launder a blocked contact sheet!
    if (longSide > config.maxSide) {
      verifiedQualifiedSources.push(covTs);
    }
  };

  if (enforceSessionChecks && activeManifests.length > 0) {
    const latestBySource = new Map();
    for (const mKey of activeManifests) {
      const entry = ledger.manifests[mKey];
      const mPath = typeof entry?.manifestPath === 'string' ? entry.manifestPath : mKey;
      const doneAt = Number(completedManifests[mKey]) || 0;
      const regAt = Number(entry?.registeredAt) || 0;
      const alreadyCompleted = doneAt > 0 && doneAt >= regAt;

      if (isUnsafeNetworkPath(mPath)) {
        if (!alreadyCompleted) {
          reasons.push(`Registered manifest path resolves to a network/UNC target (${basename(dirname(mPath))}).`);
        }
        continue;
      }

      if (!safeExistsSync(mPath)) {
        // Allow post-signoff cleanup of tile folders once QC for that manifest already passed
        if (!alreadyCompleted) {
          uncompletedBrokenManifests.push({ mKey, mPath, entry, regAt, kind: 'deleted' });
        }
        continue;
      }
      let mData = null;
      let curManifestSha = null;
      try {
        const rawBuf = readFileSync(mPath);
        curManifestSha = createHash('sha256').update(rawBuf).digest('hex');
        mData = JSON.parse(rawBuf.toString('utf8'));
      } catch {
        mData = null;
      }
      const validSources =
        mData && typeof mData === 'object' && mData.schemaVersion === 1 && Array.isArray(mData.sources)
          ? mData.sources.filter((s) => s && typeof s === 'object' && typeof s.path === 'string' && !isUnsafeNetworkPath(s.path))
          : [];
      // Overwriting an uncompleted manifest with `{}`, truncated JSON, or `{"schemaVersion":1,"sources":[]}` must block just like deletion!
      if (validSources.length === 0) {
        if (!alreadyCompleted) {
          uncompletedBrokenManifests.push({ mKey, mPath, entry, regAt, kind: 'corrupted' });
        }
        continue;
      }

      // Check authoritative visual-guard manifest index (catches same-command `frames ... && node -e` tampering and >25MiB video tampering)
      const indexEntry = findLatestIndexEntryForManifest(mPath, config.stateDir);
      const authoritative = Boolean(indexEntry || entry?.authoritative);
      const refManifestSha = indexEntry?.manifestSha256 || entry?.manifestSha256 || null;
      if (refManifestSha && curManifestSha && curManifestSha !== refManifestSha) {
        reasons.push(
          `Registered 1:1 manifest (${basename(dirname(mPath))}) was modified after generation by visual-guard. Re-slice / re-extract and inspect all tiles before signing off.`,
        );
      }

      liveManifestKeys.add(mKey);
      const manifestTs = Date.parse(mData.createdAt || '') || regAt || 0;
      const currentKeys = new Set();
      const entrySnaps =
        (indexEntry?.sourceSnapshots && typeof indexEntry.sourceSnapshots === 'object' ? indexEntry.sourceSnapshots : null) ||
        (entry?.sourceSnapshots && typeof entry.sourceSnapshots === 'object' ? entry.sourceSnapshots : null);
      for (const src of validSources) {
        const sk = pathKey(src.path);
        currentKeys.add(sk);
        const srcTs = Date.parse(src.slicedAt || '') || manifestTs;
        const prev = latestBySource.get(sk);
        const snap = entrySnaps?.[sk] ? { ...entrySnaps[sk], authoritative } : null;
        if (!prev || srcTs >= prev.ts) {
          latestBySource.set(sk, { ts: srcTs, src, manifest: mData, snapshot: snap });
        }
      }
      const registeredSources =
        Array.isArray(indexEntry?.sources) && indexEntry.sources.length > 0
          ? indexEntry.sources
          : (Array.isArray(entry?.sources) ? entry.sources : []);
      if (!alreadyCompleted && registeredSources.length > 0) {
        const missingFromFile = registeredSources.filter((sk) => typeof sk === 'string' && sk && !currentKeys.has(sk));
        if (missingFromFile.length > 0) {
          droppedManifestEntries.push({ mPath, regAt, missingSources: missingFromFile });
        }
      }
    }

    const hashTaintedEntries = Object.values(taintedProxies).filter(
      (rec) => rec && typeof rec.sourcePath === 'string' && typeof rec.sha256 === 'string' && rec.sha256,
    );
    for (const [sk, { src, manifest: srcManifest, snapshot: expectedSnapshot }] of latestBySource.entries()) {
      checkedSources.add(sk);
      // Never allow a session-tainted downscaled proxy (e.g. 4K -> 1080p image or 4K PNG -> 1080p MP4, even if renamed/copied) to be laundered!
      let taintedRec = taintedProxies[sk];
      let srcDiskSha = null;
      let srcDiskSize = null;
      const getSrcDiskSize = () => {
        if (srcDiskSize === null && safeExistsSync(src.path)) {
          try { srcDiskSize = statSync(src.path).size; } catch { srcDiskSize = -1; }
        }
        return srcDiskSize;
      };
      const getSrcDiskSha = () => {
        if (srcDiskSha === null && safeExistsSync(src.path)) {
          try { srcDiskSha = sha256File(src.path); } catch { srcDiskSha = ''; }
        }
        return srcDiskSha;
      };
      if (taintedRec && typeof taintedRec.sourcePath === 'string') {
        if (taintedRec.sha256 && safeExistsSync(src.path)) {
          if (typeof taintedRec.size === 'number' && getSrcDiskSize() !== taintedRec.size) {
            taintedRec = null;
          } else {
            const curSha = getSrcDiskSha();
            if (curSha && curSha !== taintedRec.sha256) taintedRec = null;
          }
        }
      } else {
        taintedRec = null;
      }
      if (!taintedRec && hashTaintedEntries.length > 0 && safeExistsSync(src.path)) {
        const sz = getSrcDiskSize();
        const sizeMatches = hashTaintedEntries.filter(
          (rec) => pathKey(rec.sourcePath) !== sk && (rec.size == null || rec.size === sz),
        );
        if (sizeMatches.length > 0) {
          const curSha = getSrcDiskSha();
          if (curSha) {
            taintedRec = sizeMatches.find((rec) => rec.sha256 === curSha) || null;
          }
        }
      }
      if (taintedRec && typeof taintedRec.sourcePath === 'string') {
        const isVidSrc = VIDEO_EXT_RE.test(taintedRec.sourcePath);
        const fixAction = isVidSrc
          ? `visual-guard frames "${taintedRec.sourcePath}" --out "<framesDir>"${sizeFlags}`
          : `visual-guard slice "${taintedRec.sourcePath}"${sizeFlags}`;
        reasons.push(
          `Manifest source "${basename(src.path)}" (${taintedRec.outW}x${taintedRec.outH}) was downscaled from "${basename(taintedRec.sourcePath)}" (${taintedRec.sourceW}x${taintedRec.sourceH}) in this session. Inspect the full-resolution original instead: \`${fixAction}\`.`,
        );
        continue;
      }

      // Compute latest tile verification timestamp for this source (dedupe repeated tile paths to stay O(unique) on hash-bomb manifests)
      let latestReadTs = 0;
      if (Object.keys(verified).length > 0 && Array.isArray(src.tiles)) {
        const seenTilePaths = new Set();
        for (const t of src.tiles) {
          if (!t || typeof t.path !== 'string' || seenTilePaths.has(t.path)) continue;
          seenTilePaths.add(t.path);
          if (isUnsafeNetworkPath(t.path)) continue;
          const rec = verified[pathKey(t.path)];
          if (rec && rec.nativeOk) {
            const vAt = Number(rec.verifiedAt) || 0;
            if (vAt > latestReadTs) latestReadTs = vAt;
          }
        }
      }

      // If QC already passed for this exact source snapshot (sha256/slicedAt) and the temporary original
      // image was later deleted while tiles remain, allow post-QC cleanup of the temp source!
      if (!safeExistsSync(src.path)) {
        const doneSrc = completedSources[sk];
        const sameSnapshot =
          doneSrc &&
          (doneSrc.sha256 ? doneSrc.sha256 === src.sha256 : true) &&
          (doneSrc.slicedAt ? doneSrc.slicedAt === src.slicedAt : true);
        if (sameSnapshot) {
          recordQualifiedSource(src, Math.max(latestReadTs, Number(doneSrc.completedAt) || 0));
          verifiedSourcesList.push({
            key: sk,
            path: normPath(src.path),
            sha256: src.sha256 || null,
            size: typeof src.size === 'number' ? src.size : null,
            mtimeMs: typeof src.mtimeMs === 'number' ? src.mtimeMs : null,
            sourceKind: src.sourceKind || (VIDEO_EXT_RE.test(src.path) ? 'video' : 'image'),
            slicedAt: src.slicedAt || null,
          });
          continue;
        }
      }
      try {
        const cov = verifySourceCoverage(src, verified, {
          manifest: srcManifest,
          config,
          probeFn,
          expectedSnapshot,
          hashCache: sharedHashCache,
          hashBudget: sharedHashBudget,
        });
        if (!cov.ok) {
          reasons.push(...cov.reasons);
        } else {
          recordQualifiedSource(src, latestReadTs || Date.now());
          verifiedSourcesList.push({
            key: sk,
            path: normPath(src.path),
            sha256: src.sha256 || null,
            size: typeof src.size === 'number' ? src.size : null,
            mtimeMs: typeof src.mtimeMs === 'number' ? src.mtimeMs : null,
            sourceKind: src.sourceKind || (VIDEO_EXT_RE.test(src.path) ? 'video' : 'image'),
            slicedAt: src.slicedAt || null,
          });
        }
      } catch (err) {
        reasons.push(`Failed to verify manifest source "${basename(src.path)}": ${err?.code || err?.message || 'error'}`);
      }
    }

    // Check EVERY deleted or corrupted/emptied uncompleted manifest per source — never exempt
    // because some OTHER unrelated manifest is still alive!
    if (uncompletedBrokenManifests.length > 0 || droppedManifestEntries.length > 0) {
      let indexByPath = null;
      const getIndexByPath = () => {
        if (!indexByPath) {
          indexByPath = new Map();
          const idx = loadManifestIndex(config.stateDir);
          for (const e of idx.entries || []) {
            if (e && typeof e.manifestPath === 'string') {
              indexByPath.set(pathKey(e.manifestPath), e);
            }
          }
        }
        return indexByPath;
      };

      for (const del of uncompletedBrokenManifests) {
        let delSources = Array.isArray(del.entry?.sources) ? del.entry.sources.filter((s) => typeof s === 'string' && s) : [];
        if (delSources.length === 0) {
          const idxEntry = getIndexByPath().get(pathKey(del.mPath));
          if (idxEntry && Array.isArray(idxEntry.sources)) {
            delSources = idxEntry.sources.filter((s) => typeof s === 'string' && s);
          }
        }
        const allSupersededOrDone =
          delSources.length > 0 &&
          delSources.every((sk) => {
            if (latestBySource.has(sk)) return true;
            const cs = completedSources[sk];
            return Boolean(cs && (cs.completedAt || 0) >= del.regAt);
          });
        if (!allSupersededOrDone) {
          const verb = del.kind === 'corrupted' ? 'corrupted or emptied' : 'deleted';
          reasons.push(
            `Registered 1:1 tile manifest was ${verb} before completing visual QC (${basename(dirname(del.mPath))}). Re-slice and inspect all tiles before signing off.`,
          );
        }
      }

      for (const dropped of droppedManifestEntries) {
        const allResolved = dropped.missingSources.every((sk) => {
          if (latestBySource.has(sk)) return true;
          const cs = completedSources[sk];
          return Boolean(cs && (cs.completedAt || 0) >= dropped.regAt);
        });
        if (!allResolved) {
          reasons.push(
            `Registered 1:1 tile manifest dropped unverified source(s) before completing visual QC (${basename(dirname(dropped.mPath))}). Re-slice and inspect all tiles before signing off.`,
          );
        }
      }
    }
  }

  // Block when a previously completed source was re-captured/modified on disk AND its old tile
  // manifest was deleted (so it was not checked in `latestBySource` above), unless a new live manifest already verified it!
  if (enforceSessionChecks && staleCompletedSources.size > 0) {
    for (const [sk, staleRec] of staleCompletedSources.entries()) {
      if (checkedSources.has(sk)) continue;
      checkedSources.add(sk);
      const fixCmd =
        staleRec.sourceKind === 'video'
          ? `visual-guard frames "${staleRec.path}" --out "<framesDir>"${sizeFlags}`
          : `visual-guard slice "${staleRec.path}"${sizeFlags}`;
      reasons.push(
        `Source "${basename(staleRec.path)}" was modified on disk after previous 1:1 visual QC completed (and its previous tile manifest is no longer present). Re-run \`${fixCmd}\` and inspect all new 1:1 tiles.`,
      );
    }
  }

  // Helper: has the session verified a native 1:1 video read (>= minVideoShortSide) AFTER a given timestamp?
  const hasVerifiedNativeVideoSince = (sinceMs) =>
    Object.values(verified).some((rec) => {
      if (!rec || !rec.nativeOk || typeof rec.path !== 'string' || !VIDEO_EXT_RE.test(rec.path)) return false;
      if ((rec.verifiedAt || 0) < sinceMs) return false;
      if (findPairedMasterVideo(rec.path)) return false;
      const w = Number(rec.width) || 0;
      const h = Number(rec.height) || 0;
      return w > 0 && h > 0 && Math.min(w, h) >= config.minVideoShortSide;
    });

  // 3. Check any media that PreToolUse blocked earlier in this session using rule-specific recovery criteria!
  if (enforceSessionChecks) {
    for (const [bk, bRec] of Object.entries(blockedMedia)) {
      if (checkedSources.has(bk)) continue;
      const bp = bRec?.path;
      const rule = bRec?.rule || 'oversized-image-read';
      if (typeof bp !== 'string' || (rule !== 'unsafe-deep-path-read' && !safeExistsSync(bp))) continue;
      if (!isInScope(bp, config)) continue;

      const blockedAt = Number(bRec.blockedAt) || 0;
      checkedSources.add(bk);

      if (rule === 'no-contact-sheet-read') {
        // Recovery requires completing a qualified 1:1 tile/frame manifest (oversized >maxSide image or
        // native >=minVideoShortSide video, never a contact sheet or tiny <=maxSide logo) AFTER the block!
        if (verifiedQualifiedSources.some((ts) => ts >= blockedAt)) continue;
        reasons.push(
          `Blocked contact sheet "${basename(bp)}" was attempted without completing 1:1 native-pixel inspection. Slice the original full-resolution image (not the contact sheet) with \`visual-guard slice "<original>"${sizeFlags}\` and read all generated tiles.`,
        );
        continue;
      }

      if (rule === 'oversized-pdf-image-read') {
        if (verifiedQualifiedSources.some((ts) => ts >= blockedAt)) continue;
        reasons.push(
          `Blocked raster-image PDF "${basename(bp)}" without completing 1:1 native-pixel inspection of the original image. Run \`visual-guard slice "<original>"${sizeFlags}\` and read all generated tiles.`,
        );
        continue;
      }

      if (rule === 'unsafe-deep-path-read') {
        if (verifiedQualifiedSources.some((ts) => ts >= blockedAt)) continue;
        reasons.push(
          `Blocked excessively deep/symlinked media path "${basename(bp)}" without completing 1:1 native-pixel inspection via a direct local path (\`visual-guard slice "<original>"${sizeFlags}\`).`,
        );
        continue;
      }

      if (rule === 'downscaled-proxy-read') {
        const origPath = typeof bRec.sourcePath === 'string' && safeExistsSync(bRec.sourcePath) ? bRec.sourcePath : null;
        if (origPath) {
          const indexedOrig = findLatestManifestForSource(origPath, config.stateDir);
          if (
            indexedOrig &&
            verifySourceCoverage(indexedOrig.source, verified, {
              manifest: indexedOrig.data,
              config,
              probeFn,
              hashCache: sharedHashCache,
              hashBudget: sharedHashBudget,
            }).ok
          ) continue;
          reasons.push(
            `Blocked downscaled proxy "${basename(bp)}" without inspecting full-resolution source "${basename(origPath)}". Run \`visual-guard slice "${origPath}"${sizeFlags}\` and read all generated tiles.`,
          );
          continue;
        }
        if (verifiedQualifiedSources.some((ts) => ts >= blockedAt)) continue;
        reasons.push(
          `Blocked downscaled proxy "${basename(bp)}" without completing 1:1 native-pixel inspection of the original source (\`visual-guard slice "<original>"${sizeFlags}\`).`,
        );
        continue;
      }

      if (rule === 'read-master-not-preview') {
        // Recovery means inspecting the paired 1080p master directly or via `visual-guard frames`
        const paired = findPairedMasterVideo(bp);
        if (paired) {
          const pk = pathKey(paired);
          const pairedRec = verified[pk];
          if (pairedRec && pairedRec.nativeOk) continue;
          const pairedManifest = findLatestManifestForSource(paired, config.stateDir);
          if (
            pairedManifest &&
            verifySourceCoverage(pairedManifest.source, verified, {
              manifest: pairedManifest.data,
              config,
              probeFn,
              hashCache: sharedHashCache,
              hashBudget: sharedHashBudget,
            }).ok
          ) continue;
          reasons.push(
            `Blocked 720p preview "${basename(bp)}" without inspecting paired 1080p master "${basename(paired)}". Inspect "${basename(paired)}" directly or extract 1:1 frames with \`visual-guard frames "${paired}" --out "<framesDir>"${sizeFlags}\`.`,
          );
          continue;
        }
        if (verifiedQualifiedVideoSources.some((ts) => ts >= blockedAt) || hasVerifiedNativeVideoSince(blockedAt)) continue;
        reasons.push(
          `Blocked preview video "${basename(bp)}" without completing native-resolution video inspection. Run \`visual-guard frames "<master-video>" --out "<framesDir>"${sizeFlags}\` and inspect the extracted 1:1 frames.`,
        );
        continue;
      }

      if (rule === 'lowres-video-read') {
        // Only a verified native (>= minVideoShortSide) video or its extracted 1:1 frames can clear this!
        if (verifiedQualifiedVideoSources.some((ts) => ts >= blockedAt) || hasVerifiedNativeVideoSince(blockedAt)) continue;
        reasons.push(
          `Blocked low-resolution video "${basename(bp)}" without inspecting a native-resolution video or 1:1 extracted frames (\`visual-guard frames "<video>" --out "<framesDir>"${sizeFlags}\`).`,
        );
        continue;
      }

      // If blocked media is a raw extracted frame inside `<out>/_raw_frames/`, check its parent manifest's video source!
      if (basename(dirname(bp)).toLowerCase() === '_raw_frames') {
        const parentManifest = readManifestIfPresent(dirname(dirname(bp)));
        if (parentManifest && Array.isArray(parentManifest.data?.sources)) {
          const rawName = basename(bp);
          const rawKey = pathKey(bp);
          const ownerSrc = parentManifest.data.sources.find((s) => {
            if (!s || typeof s !== 'object') return false;
            if (Array.isArray(s.rawFramePaths) && s.rawFramePaths.some((rp) => typeof rp === 'string' && !isNetworkUncPath(rp) && pathKey(rp) === rawKey)) {
              return true;
            }
            if (Array.isArray(s.tiles) && s.tiles.some((t) => t && t.frameSource === rawName)) {
              return true;
            }
            return false;
          });
          if (ownerSrc) {
            const cov = verifySourceCoverage(ownerSrc, verified, {
              manifest: parentManifest.data,
              config,
              probeFn,
              hashCache: sharedHashCache,
              hashBudget: sharedHashBudget,
            });
            if (!cov.ok) reasons.push(...cov.reasons);
            continue;
          }
        }
      }

      // Default (`oversized-image-read`): the specific blocked oversized image must be sliced & verified 100%
      const indexed = findLatestManifestForSource(bp, config.stateDir);
      if (indexed) {
        const idxSnap = indexed.indexEntry?.sourceSnapshots?.[pathKey(bp)]
          ? { ...indexed.indexEntry.sourceSnapshots[pathKey(bp)], authoritative: true }
          : null;
        const cov = verifySourceCoverage(indexed.source, verified, {
          manifest: indexed.data,
          config,
          probeFn,
          expectedSnapshot: idxSnap,
          hashCache: sharedHashCache,
          hashBudget: sharedHashBudget,
        });
        if (!cov.ok) reasons.push(...cov.reasons);
      } else {
        reasons.push(
          `Blocked media "${basename(bp)}" (${rule}) was never sliced and inspected at 1:1 native pixels. Run \`visual-guard slice "${bp}"${sizeFlags}\` and read all generated tiles.`,
        );
      }
    }

    // 3.5. If a downscaled proxy was generated in this session, require 1:1 inspection of its full-resolution source
    for (const tRec of Object.values(taintedProxies)) {
      const origPath = typeof tRec?.sourcePath === 'string' ? tRec.sourcePath : null;
      if (!origPath || isUnsafeNetworkPath(origPath) || !safeExistsSync(origPath) || !isInScope(origPath, config)) continue;
      const okKey = pathKey(origPath);
      if (checkedSources.has(okKey)) continue;
      checkedSources.add(okKey);
      const indexedOrig = findLatestManifestForSource(origPath, config.stateDir);
      if (
        indexedOrig &&
        verifySourceCoverage(indexedOrig.source, verified, {
          manifest: indexedOrig.data,
          config,
          probeFn,
          hashCache: sharedHashCache,
          hashBudget: sharedHashBudget,
        }).ok
      ) {
        continue;
      }
      const isVidSrc = VIDEO_EXT_RE.test(origPath);
      const fixCmd = isVidSrc
        ? `visual-guard frames "${origPath}" --out "<framesDir>"${sizeFlags}`
        : `visual-guard slice "${origPath}"${sizeFlags}`;
      reasons.push(
        `A downscaled proxy ("${basename(tRec.path || 'output')}") was created from "${basename(origPath)}" in this session without completing 1:1 native-pixel inspection of the original. Run \`${fixCmd}\` and read all generated tiles.`,
      );
    }
  }

  // 4. Check any media paths directly embedded or cited in a completion claim or blocked-media mention
  if (hasEmbed || claimsDone || hasBlockedMediaMention) {
    for (const p of replyMedia) {
      if (typeof p !== 'string' || isUnsafeNetworkPath(p) || !safeExistsSync(p)) continue;
      let pStat;
      try {
        pStat = statSync(p);
      } catch {
        continue;
      }
      if (!pStat.isFile()) continue;
      const pk = pathKey(p);

      // If this path itself is a 1:1 tile inside a manifest, verify its parent source's FULL coverage
      // (catches embedding a single tile from an unregistered manifest with 0/N tiles actually read!)
      const tileMembership = findManifestForTile(p);
      if (tileMembership) {
        const src = tileMembership.source;
        if (src && typeof src.path === 'string' && !isUnsafeNetworkPath(src.path)) {
          const sk = pathKey(src.path);
          if (!checkedSources.has(sk)) {
            checkedSources.add(sk);
            const idxE = findLatestIndexEntryForManifest(tileMembership.manifestPath, config.stateDir);
            const idxSnap = idxE?.sourceSnapshots?.[sk] ? { ...idxE.sourceSnapshots[sk], authoritative: true } : null;
            const cov = verifySourceCoverage(src, verified, {
              manifest: tileMembership.data,
              config,
              probeFn,
              expectedSnapshot: idxSnap,
              hashCache: sharedHashCache,
              hashBudget: sharedHashBudget,
            });
            if (!cov.ok) reasons.push(...cov.reasons);
          }
        }
        continue;
      }

      if (checkedSources.has(pk)) continue;
      checkedSources.add(pk);

      // For PDF paths cited in a visual sign-off, block if tainted or embedding an oversized (>maxSide) raster image
      // (while allowing plain text/spec PDFs without oversized raster images).
      if (PDF_EXT_RE.test(p)) {
        if (taintedProxies[pk]) {
          reasons.push(
            `PDF "${basename(p)}" was created from an oversized raster image in this session. Inspect the original full-resolution image with \`visual-guard slice\` instead of reading a rasterized PDF.`,
          );
          continue;
        }
        const pdfInfo = probePdfImageWrapper(p);
        if (pdfInfo && (pdfInfo.scanTruncated || (pdfInfo.hasRasterImage && Math.max(pdfInfo.width, pdfInfo.height) > config.maxSide))) {
          const what = pdfInfo.scanTruncated
            ? `PDF "${basename(p)}" could not be fully scanned because ${describePdfScanTruncation(pdfInfo.truncatedReason)}, so it`
            : `Oversized raster image embedded in PDF "${basename(p)}" (${pdfInfo.width}x${pdfInfo.height} > maxSide ${config.maxSide}px)`;
          reasons.push(
            `${what} cannot be verified at 1:1 via Read. Slice the original image with \`visual-guard slice "<original>"${sizeFlags}\` and read all generated tiles.`,
          );
        }
        continue;
      }

      // Check if an indexed manifest covers this source
      const indexed = findLatestManifestForSource(p, config.stateDir);
      if (indexed) {
        const idxSnap = indexed.indexEntry?.sourceSnapshots?.[pk]
          ? { ...indexed.indexEntry.sourceSnapshots[pk], authoritative: true }
          : null;
        const cov = verifySourceCoverage(indexed.source, verified, {
          manifest: indexed.data,
          config,
          probeFn,
          expectedSnapshot: idxSnap,
          hashCache: sharedHashCache,
          hashBudget: sharedHashBudget,
        });
        if (!cov.ok) reasons.push(...cov.reasons);
        continue;
      }

      // No manifest exists: check if image is oversized (>maxSide) or unverified
      let info = null;
      try { info = probeFn(p); } catch { info = null; }
      if (info && IMAGE_EXT_RE.test(p) && Math.max(info.width, info.height) > config.maxSide) {
        reasons.push(
          `Oversized image "${basename(p)}" (${info.width}x${info.height} > maxSide ${config.maxSide}px) was reported without 1:1 tile slicing. Run \`visual-guard slice "${p}"${sizeFlags}\` and read all generated tiles.`,
        );
        continue;
      }

      // Small image (<=maxSide) or native video: verify direct read at current mtime
      const rec = verified[pk];
      const curMtime = pStat.mtimeMs;
      if (!rec || !rec.nativeOk || rec.verifiedAt < curMtime - 2000) {
        reasons.push(`No verified 1:1 read recorded for "${basename(p)}" at its current file timestamp.`);
      }
    }
  }

  const block = reasons.length > 0;
  return {
    block,
    reasons: [...new Set(reasons)],
    verifiedManifestKeys: !block && enforceSessionChecks ? [...liveManifestKeys] : [],
    verifiedSources: !block && enforceSessionChecks ? verifiedSourcesList : [],
  };
}
