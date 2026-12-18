/** FE M4 品牌矢量图标（开口六边形 APK 容器 + 极简安卓剪影） */
export function BrandMark({ size = 24 }: { size?: number }) {
  const radius = Math.max(5, Math.round(size * 0.22));
  return (
    <span
      className="brand-mark-svg"
      style={{
        width: size,
        height: size,
        borderRadius: radius,
        display: "inline-flex",
        alignItems: "center",
        justifyContent: "center",
        flexShrink: 0,
        background: "#121317",
        border: "1px solid #2e3240",
        overflow: "hidden",
      }}
      aria-hidden="true"
    >
      <svg
        viewBox="160 160 704 704"
        width={size}
        height={size}
        xmlns="http://www.w3.org/2000/svg"
      >
        <polygon
          fill="#f3f4f6"
          points="512.0,244.0 744.1,378.0 744.1,646.0 512.0,780.0 279.9,646.0 279.9,378.0"
        />
        <polygon
          fill="#121317"
          points="512.0,292.0 702.5,402.0 702.5,622.0 512.0,732.0 321.5,622.0 321.5,402.0"
        />
        <polygon
          fill="#121317"
          points="612.2,606.8 548.2,643.8 613.2,756.4 677.2,719.4"
        />
        <line
          x1="460.8"
          y1="481.3"
          x2="426.0"
          y2="421.0"
          stroke="#4ec486"
          strokeWidth="16"
          strokeLinecap="round"
        />
        <line
          x1="563.2"
          y1="481.3"
          x2="598.0"
          y2="421.0"
          stroke="#4ec486"
          strokeWidth="16"
          strokeLinecap="round"
        />
        <path
          d="M 384.0 570.0 A 128.0 128.0 0 0 1 640.0 570.0 Z"
          fill="#4ec486"
        />
        <circle cx="458.0" cy="522.0" r="13.5" fill="#121317" />
        <circle cx="566.0" cy="522.0" r="13.5" fill="#121317" />
      </svg>
    </span>
  );
}
