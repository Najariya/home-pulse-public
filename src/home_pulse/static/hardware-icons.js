// Home Pulse hardware drawings: multi-tone sculpted SVGs, one per kind of device.
// The status LED follows the live device state. Approved Flagship v2 artwork, plus a phone,
// printer, cast screen, air purifier and laptop in the same style. A counter keeps each
// drawing's gradient ids unique on the page, and inputs are coerced to known values (the
// result is inserted as trusted markup).

let hwSeq = 0;

window.HW_ICONS = function hwIcon(type, status = "online", size = 44) {
  const n = ++hwSeq;
  size = Math.max(8, Math.min(128, Number(size) || 44));
  const led =
    status === "offline" ? "#EF4444" :
    status === "degraded" ? "#F59E0B" :
    status === "unknown" ? "#94A3B8" : "#10B981";
  const ledGlow =
    status === "offline" ? "rgba(239,68,68,0.45)" :
    status === "degraded" ? "rgba(245,158,11,0.4)" :
    status === "unknown" ? "rgba(148,163,184,0.25)" : "rgba(16,185,129,0.45)";

  const wrap = (inner) =>
    `<svg width="${size}" height="${size}" viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">${inner}</svg>`;

  switch (type) {
    case "ont":
      return wrap(`
        <defs>
          <linearGradient id="ontBody-${n}" x1="8" y1="22" x2="56" y2="48" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#F8FAFC"/>
            <stop offset="100%" stop-color="#DCE3EE"/>
          </linearGradient>
        </defs>
        <rect x="7" y="21" width="50" height="25" rx="6" fill="url(#ontBody-${n})" stroke="#94A3B8" stroke-width="1.2"/>
        <rect x="7" y="37" width="50" height="9" rx="4" fill="#1E293B"/>
        <rect x="13" y="26" width="12" height="5" rx="1.5" fill="#CBD5E1"/>
        <circle cx="15" cy="41.5" r="2.2" fill="${led}"/>
        <circle cx="15" cy="41.5" r="4.5" fill="${ledGlow}"/>
        <circle cx="23" cy="41.5" r="1.8" fill="#10B981"/>
        <circle cx="30" cy="41.5" r="1.8" fill="#38BDF8"/>
        <circle cx="37" cy="41.5" r="1.8" fill="#94A3B8"/>
        <rect x="45" y="39.5" width="7" height="4" rx="1" fill="#10B981" fill-opacity="0.3" stroke="#10B981" stroke-width="0.8"/>
        <path d="M16 14v7M48 14v7" stroke="#64748B" stroke-width="2.4" stroke-linecap="round"/>
      `);

    case "mesh":
      return wrap(`
        <defs>
          <linearGradient id="meshCyl-${n}" x1="17" y1="12" x2="47" y2="52" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#FFFFFF"/>
            <stop offset="55%" stop-color="#EEF2F7"/>
            <stop offset="100%" stop-color="#CBD5E1"/>
          </linearGradient>
        </defs>
        <ellipse cx="32" cy="52" rx="16" ry="4.5" fill="#0F172A" fill-opacity="0.14"/>
        <path d="M18 16c0-2.8 6.3-5 14-5s14 2.2 14 5v31c0 2.8-6.3 5-14 5s-14-2.2-14-5V16Z" fill="url(#meshCyl-${n})" stroke="#94A3B8" stroke-width="1.1"/>
        <ellipse cx="32" cy="16" rx="14" ry="4.8" fill="#F8FAFC" stroke="#CBD5E1" stroke-width="1"/>
        <ellipse cx="32" cy="16" rx="8" ry="2.6" fill="#E2E8F0"/>
        <path d="M23 47.5c2.6 1 5.7 1.5 9 1.5s6.4-.5 9-1.5" stroke="${led}" stroke-width="2.4" stroke-linecap="round"/>
        <ellipse cx="32" cy="48.5" rx="9" ry="2" fill="${ledGlow}"/>
      `);

    case "router":
      return wrap(`
        <defs>
          <linearGradient id="rtBody-${n}" x1="8" y1="30" x2="56" y2="50" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#334155"/>
            <stop offset="100%" stop-color="#0F172A"/>
          </linearGradient>
        </defs>
        <path d="M18 31 12 11M46 31 52 11M32 30V13" stroke="#475569" stroke-width="2.6" stroke-linecap="round"/>
        <rect x="8" y="30" width="48" height="20" rx="5.5" fill="url(#rtBody-${n})" stroke="#475569" stroke-width="1.1"/>
        <rect x="13" y="34" width="38" height="2.5" rx="1.2" fill="#1E293B"/>
        <circle cx="16" cy="42.5" r="2.2" fill="${led}"/>
        <circle cx="16" cy="42.5" r="4.5" fill="${ledGlow}"/>
        <circle cx="24" cy="42.5" r="1.7" fill="#38BDF8"/>
        <circle cx="31" cy="42.5" r="1.7" fill="#10B981"/>
        <rect x="41" y="40.5" width="10" height="4" rx="1.5" fill="#1E293B"/>
      `);

    case "switch":
      return wrap(`
        <defs>
          <linearGradient id="swMetal-${n}" x1="6" y1="22" x2="58" y2="44" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#E2E8F0"/>
            <stop offset="50%" stop-color="#CBD5E1"/>
            <stop offset="100%" stop-color="#94A3B8"/>
          </linearGradient>
        </defs>
        <rect x="6" y="21" width="52" height="22" rx="4.5" fill="url(#swMetal-${n})" stroke="#64748B" stroke-width="1.1"/>
        <rect x="9" y="24" width="46" height="16" rx="2.5" fill="#1E293B"/>
        ${[0,1,2,3,4,5,6,7].map((i) => {
          const x = 12 + i * 5.2;
          const active = i < 6;
          return `
            <rect x="${x}" y="30" width="3.8" height="6.5" rx="0.8" fill="#0F172A" stroke="#475569" stroke-width="0.6"/>
            <circle cx="${x + 1.9}" cy="27.3" r="1.1" fill="${active ? '#10B981' : '#475569'}"/>
          `;
        }).join("")}
      `);

    case "nvr":
      return wrap(`
        <defs>
          <linearGradient id="nvrChassis-${n}" x1="6" y1="20" x2="58" y2="46" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#1E293B"/>
            <stop offset="100%" stop-color="#0B1120"/>
          </linearGradient>
        </defs>
        <rect x="6" y="19" width="52" height="26" rx="5" fill="url(#nvrChassis-${n})" stroke="#475569" stroke-width="1.2"/>
        <line x1="10" y1="32" x2="54" y2="32" stroke="#334155" stroke-width="1"/>
        <rect x="11" y="23.5" width="18" height="4.5" rx="1.5" fill="#0F172A" stroke="#334155" stroke-width="0.8"/>
        <circle cx="44" cy="25.8" r="2" fill="${led}"/>
        <circle cx="44" cy="25.8" r="4.2" fill="${ledGlow}"/>
        <circle cx="51" cy="25.8" r="1.8" fill="#F59E0B"/>
        <rect x="11" y="36.5" width="26" height="4" rx="1.5" fill="#334155"/>
        <rect x="43" y="36.5" width="10" height="4" rx="1.5" fill="#334155"/>
      `);

    case "camera_dome":
      return wrap(`
        <defs>
          <linearGradient id="domeShell-${n}" x1="14" y1="14" x2="50" y2="48" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#FFFFFF"/>
            <stop offset="100%" stop-color="#CBD5E1"/>
          </linearGradient>
          <radialGradient id="domeLens-${n}" cx="30" cy="30" r="12" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#334155"/>
            <stop offset="65%" stop-color="#0F172A"/>
            <stop offset="100%" stop-color="#020617"/>
          </radialGradient>
        </defs>
        <circle cx="32" cy="32" r="22" fill="url(#domeShell-${n})" stroke="#94A3B8" stroke-width="1.2"/>
        <circle cx="32" cy="32" r="14.5" fill="url(#domeLens-${n})" stroke="#475569" stroke-width="1"/>
        <circle cx="32" cy="32" r="6" fill="#1E293B" stroke="#38BDF8" stroke-opacity="0.55" stroke-width="1"/>
        <circle cx="29.5" cy="29.5" r="2.1" fill="#E0F2FE" fill-opacity="0.7"/>
        <circle cx="45" cy="20" r="2.4" fill="${led}"/>
        <circle cx="45" cy="20" r="5" fill="${ledGlow}"/>
      `);

    case "camera_bullet":
      return wrap(`
        <defs>
          <linearGradient id="bulBody-${n}" x1="10" y1="20" x2="52" y2="42" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#FFFFFF"/>
            <stop offset="100%" stop-color="#CBD5E1"/>
          </linearGradient>
        </defs>
        <path d="M10 47h14v-6H17v-6" stroke="#64748B" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round"/>
        <rect x="14" y="21" width="33" height="17" rx="4.5" fill="url(#bulBody-${n})" stroke="#94A3B8" stroke-width="1.2"/>
        <path d="M16 21h33l4 5H47" fill="#E2E8F0" stroke="#94A3B8" stroke-width="1"/>
        <ellipse cx="47" cy="29.5" rx="4.2" ry="6.8" fill="#0F172A" stroke="#475569" stroke-width="1"/>
        <circle cx="46.5" cy="28" r="1.6" fill="#38BDF8" fill-opacity="0.7"/>
        <circle cx="21" cy="29.5" r="2.2" fill="${led}"/>
        <circle cx="21" cy="29.5" r="4.5" fill="${ledGlow}"/>
      `);

    case "mac_studio":
      return wrap(`
        <defs>
          <linearGradient id="macAlu-${n}" x1="10" y1="18" x2="54" y2="48" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#F1F5F9"/>
            <stop offset="48%" stop-color="#DCE3EE"/>
            <stop offset="100%" stop-color="#B8C4D6"/>
          </linearGradient>
        </defs>
        <rect x="10" y="18" width="44" height="29" rx="7" fill="url(#macAlu-${n})" stroke="#94A3B8" stroke-width="1.2"/>
        <rect x="13" y="45" width="38" height="3.5" rx="1.5" fill="#1E293B"/>
        <rect x="16" y="34" width="3.8" height="1.8" rx="0.9" fill="#334155"/>
        <rect x="22" y="34" width="3.8" height="1.8" rx="0.9" fill="#334155"/>
        <rect x="29" y="34" width="7.5" height="1.8" rx="0.9" fill="#334155"/>
        <circle cx="47" cy="35" r="1.8" fill="${led}"/>
        <circle cx="47" cy="35" r="4" fill="${ledGlow}"/>
      `);

    case "mac_mini":
      return wrap(`
        <defs>
          <linearGradient id="miniAlu-${n}" x1="8" y1="26" x2="56" y2="42" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#F8FAFC"/>
            <stop offset="100%" stop-color="#C5D0E0"/>
          </linearGradient>
        </defs>
        <rect x="8" y="26" width="48" height="15" rx="5" fill="url(#miniAlu-${n})" stroke="#94A3B8" stroke-width="1.2"/>
        <rect x="13" y="39" width="38" height="3" rx="1.5" fill="#1E293B"/>
        <circle cx="49" cy="33.5" r="1.8" fill="${led}"/>
        <circle cx="49" cy="33.5" r="4" fill="${ledGlow}"/>
      `);

    case "tv":
      return wrap(`
        <defs>
          <linearGradient id="tvGlass-${n}" x1="8" y1="14" x2="56" y2="42" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#1E293B"/>
            <stop offset="45%" stop-color="#0F172A"/>
            <stop offset="100%" stop-color="#020617"/>
          </linearGradient>
        </defs>
        <rect x="7" y="13" width="50" height="31" rx="3.5" fill="url(#tvGlass-${n})" stroke="#475569" stroke-width="1.3"/>
        <path d="M10 16 26 16 10 34Z" fill="#FFFFFF" fill-opacity="0.06"/>
        <path d="M22 49h20M32 44v5" stroke="#64748B" stroke-width="2.4" stroke-linecap="round"/>
        <circle cx="32" cy="41.2" r="1.4" fill="${led}"/>
      `);

    case "vacuum":
      return wrap(`
        <defs>
          <linearGradient id="vacDisc-${n}" x1="12" y1="12" x2="52" y2="52" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#FFFFFF"/>
            <stop offset="100%" stop-color="#CBD5E1"/>
          </linearGradient>
        </defs>
        <circle cx="32" cy="32" r="22" fill="url(#vacDisc-${n})" stroke="#94A3B8" stroke-width="1.2"/>
        <circle cx="32" cy="32" r="17" stroke="#CBD5E1" stroke-width="1"/>
        <circle cx="32" cy="27" r="6.5" fill="#1E293B" stroke="#475569" stroke-width="1"/>
        <circle cx="32" cy="27" r="2.2" fill="#38BDF8"/>
        <circle cx="32" cy="43" r="2.1" fill="${led}"/>
        <circle cx="32" cy="43" r="4.5" fill="${ledGlow}"/>
      `);

    case "phone":
      return wrap(`
        <defs>
          <linearGradient id="phFrame-${n}" x1="19" y1="7" x2="45" y2="57" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#F1F5F9"/>
            <stop offset="50%" stop-color="#CBD5E1"/>
            <stop offset="100%" stop-color="#94A3B8"/>
          </linearGradient>
          <linearGradient id="phGlass-${n}" x1="22" y1="10" x2="42" y2="54" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#334155"/>
            <stop offset="55%" stop-color="#0F172A"/>
            <stop offset="100%" stop-color="#020617"/>
          </linearGradient>
        </defs>
        <path d="M18.4 20v5M18.4 28v5M45.6 23v8" stroke="#94A3B8" stroke-width="1.6" stroke-linecap="round"/>
        <rect x="19" y="7" width="26" height="50" rx="7" fill="url(#phFrame-${n})" stroke="#94A3B8" stroke-width="1"/>
        <rect x="21.2" y="9.2" width="21.6" height="45.6" rx="5.2" fill="url(#phGlass-${n})"/>
        <path d="M23 11h12L23 36Z" fill="#FFFFFF" fill-opacity="0.07"/>
        <rect x="28" y="12" width="8" height="2.6" rx="1.3" fill="#020617"/>
        <circle cx="34.4" cy="13.3" r="0.7" fill="#38BDF8" fill-opacity="0.8"/>
        <circle cx="32" cy="45" r="2.2" fill="${led}"/>
        <circle cx="32" cy="45" r="4.6" fill="${ledGlow}"/>
        <rect x="27.5" y="51.4" width="9" height="1.2" rx="0.6" fill="#E2E8F0" fill-opacity="0.55"/>
      `);

    case "printer":
      return wrap(`
        <defs>
          <linearGradient id="prBody-${n}" x1="8" y1="24" x2="56" y2="48" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#FFFFFF"/>
            <stop offset="55%" stop-color="#E8EDF4"/>
            <stop offset="100%" stop-color="#C5D0E0"/>
          </linearGradient>
          <linearGradient id="prSheet-${n}" x1="20" y1="8" x2="44" y2="26" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#FFFFFF"/>
            <stop offset="100%" stop-color="#E2E8F0"/>
          </linearGradient>
        </defs>
        <path d="M20 10.5a1.5 1.5 0 0 1 1.5-1.5h18l4.5 4.5V26H20Z" fill="url(#prSheet-${n})" stroke="#94A3B8" stroke-width="1"/>
        <path d="M24 15h11M24 18.5h15" stroke="#CBD5E1" stroke-width="1.4" stroke-linecap="round"/>
        <rect x="8" y="23" width="48" height="24" rx="5.5" fill="url(#prBody-${n})" stroke="#94A3B8" stroke-width="1.2"/>
        <path d="M12 27.5h40" stroke="#CBD5E1" stroke-width="1"/>
        <rect x="16" y="35" width="32" height="5" rx="2" fill="#1E293B"/>
        <path d="M19 38h26l2.4 13.2a1.6 1.6 0 0 1-1.6 1.8H18.2a1.6 1.6 0 0 1-1.6-1.8Z" fill="#F8FAFC" stroke="#94A3B8" stroke-width="1"/>
        <path d="M23 44h18M22.4 48h12" stroke="#94A3B8" stroke-opacity="0.7" stroke-width="1.3" stroke-linecap="round"/>
        <circle cx="49" cy="31.4" r="2" fill="${led}"/>
        <circle cx="49" cy="31.4" r="4.2" fill="${ledGlow}"/>
        <rect x="37" y="30.4" width="7" height="2" rx="1" fill="#94A3B8"/>
      `);

    case "cast":
      return wrap(`
        <defs>
          <linearGradient id="csGlass-${n}" x1="9" y1="10" x2="55" y2="40" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#334155"/>
            <stop offset="50%" stop-color="#0F172A"/>
            <stop offset="100%" stop-color="#020617"/>
          </linearGradient>
          <linearGradient id="csPuck-${n}" x1="18" y1="44" x2="46" y2="56" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#FFFFFF"/>
            <stop offset="100%" stop-color="#B8C4D6"/>
          </linearGradient>
        </defs>
        <rect x="8" y="9" width="48" height="31" rx="4" fill="url(#csGlass-${n})" stroke="#475569" stroke-width="1.2"/>
        <path d="M11 12h17L11 32Z" fill="#FFFFFF" fill-opacity="0.06"/>
        <path d="M25 31.5a4 4 0 0 0-4-4M31 31.5a10 10 0 0 0-10-10M37 31.5a16 16 0 0 0-16-16" stroke="#38BDF8" stroke-width="2.4" stroke-linecap="round"/>
        <circle cx="21.6" cy="31" r="1.7" fill="#38BDF8"/>
        <ellipse cx="32" cy="55.4" rx="15" ry="2.6" fill="#0F172A" fill-opacity="0.16"/>
        <path d="M17 48c0-2.6 6.7-4.4 15-4.4S47 45.4 47 48v3c0 2.6-6.7 4.4-15 4.4S17 53.6 17 51Z" fill="url(#csPuck-${n})" stroke="#94A3B8" stroke-width="1"/>
        <ellipse cx="32" cy="48" rx="15" ry="4.4" fill="#F8FAFC" stroke="#CBD5E1" stroke-width="0.9"/>
        <circle cx="32" cy="48" r="1.7" fill="${led}"/>
        <ellipse cx="32" cy="48" rx="4.6" ry="2.6" fill="${ledGlow}"/>
      `);

    case "air_purifier":
      return wrap(`
        <defs>
          <linearGradient id="apBody-${n}" x1="18" y1="10" x2="47" y2="56" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#FFFFFF"/>
            <stop offset="55%" stop-color="#EEF2F7"/>
            <stop offset="100%" stop-color="#C3CEDD"/>
          </linearGradient>
        </defs>
        <ellipse cx="32" cy="56" rx="15.5" ry="3.2" fill="#0F172A" fill-opacity="0.14"/>
        <path d="M18 13c0-2.9 6.3-5 14-5s14 2.1 14 5v38c0 2.9-6.3 5-14 5s-14-2.1-14-5V13Z" fill="url(#apBody-${n})" stroke="#94A3B8" stroke-width="1.1"/>
        <ellipse cx="32" cy="13" rx="14" ry="5" fill="#F8FAFC" stroke="#94A3B8" stroke-width="1"/>
        <ellipse cx="32" cy="13" rx="11" ry="3.7" fill="#1E293B"/>
        <ellipse cx="32" cy="13" rx="7.6" ry="2.4" stroke="#64748B" stroke-width="0.9"/>
        <ellipse cx="32" cy="13" rx="4" ry="1.2" stroke="#64748B" stroke-width="0.9"/>
        <path d="M32 9.4v7.2M21.4 13h21.2" stroke="#475569" stroke-width="0.8"/>
        <circle cx="32" cy="25" r="4.8" fill="#1E293B" stroke="#475569" stroke-width="0.9"/>
        <circle cx="32" cy="25" r="1.9" fill="${led}"/>
        <circle cx="32" cy="25" r="3.8" fill="${ledGlow}"/>
        <path d="M23 36v13M26.6 37v13.4M30.2 37.4v13.8M33.8 37.4v13.8M37.4 37v13.4M41 36v13" stroke="#94A3B8" stroke-opacity="0.75" stroke-width="1.3" stroke-linecap="round"/>
      `);

    case "laptop":
      return wrap(`
        <defs>
          <linearGradient id="lpScreen-${n}" x1="13" y1="12" x2="51" y2="40" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#334155"/>
            <stop offset="50%" stop-color="#0F172A"/>
            <stop offset="100%" stop-color="#1E3A5F"/>
          </linearGradient>
          <linearGradient id="lpDeck-${n}" x1="5" y1="43" x2="59" y2="52" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color="#F1F5F9"/>
            <stop offset="50%" stop-color="#DCE3EE"/>
            <stop offset="100%" stop-color="#A9B7CB"/>
          </linearGradient>
        </defs>
        <rect x="11" y="11" width="42" height="32" rx="4" fill="#CBD5E1" stroke="#94A3B8" stroke-width="1.1"/>
        <rect x="13" y="13" width="38" height="28" rx="2.4" fill="url(#lpScreen-${n})"/>
        <path d="M15 15h16L15 34Z" fill="#FFFFFF" fill-opacity="0.07"/>
        <rect x="29" y="13" width="6" height="1.8" rx="0.9" fill="#020617"/>
        <path d="M5 44h54v2.6c0 2.4-2 4.4-4.4 4.4H9.4C7 51 5 49 5 46.6Z" fill="url(#lpDeck-${n})" stroke="#94A3B8" stroke-width="1.1"/>
        <path d="M26 44h12c0 1.4-1 2.2-2.2 2.2h-7.6C27 46.2 26 45.4 26 44Z" fill="#94A3B8"/>
        <circle cx="52" cy="47.6" r="1.6" fill="${led}"/>
        <circle cx="52" cy="47.6" r="3.4" fill="${ledGlow}"/>
      `);

    default:
      return wrap(`
        <rect x="12" y="14" width="40" height="36" rx="8" fill="#E2E8F0" stroke="#94A3B8" stroke-width="1.2"/>
        <circle cx="32" cy="32" r="4" fill="${led}"/>
      `);
  }
};
