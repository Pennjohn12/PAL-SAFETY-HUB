export function generateSecureToken() {
  if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== "function") {
    throw new Error("Secure link generation is unavailable. Try again from a supported browser.");
  }
  const bytes = new Uint8Array(24);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("");
}

export function getShareableProjectsPageUrl(publicProjectsUrl) {
  const localHostnames = ["", "localhost", "127.0.0.1"];
  const isLocalFile = window.location.protocol === "file:";
  const isLocalHost = localHostnames.includes(window.location.hostname);
  if (isLocalFile || isLocalHost) return publicProjectsUrl;

  const url = new URL(window.location.href);
  url.search = "";
  url.hash = "";
  if (!url.pathname.toLowerCase().endsWith("/projects.html")) {
    url.pathname = url.pathname.replace(/\/?$/, "/projects.html");
  }
  return url.toString();
}

export function getSafetySignatureLink(publicProjectsUrl, projectId, formId, token) {
  const url = new URL(getShareableProjectsPageUrl(publicProjectsUrl));
  url.search = "";
  url.hash = "";
  url.searchParams.set("safetyProjectId", projectId);
  url.searchParams.set("safetyFormId", formId);
  url.searchParams.set("safetyToken", token);
  return url.toString();
}

export function getTicketSignatureLink(publicProjectsUrl, projectId, ticketId, token) {
  const url = new URL(getShareableProjectsPageUrl(publicProjectsUrl));
  url.search = "";
  url.hash = "";
  url.searchParams.set("ticketProjectId", projectId);
  url.searchParams.set("ticketId", ticketId);
  url.searchParams.set("ticketToken", token);
  return url.toString();
}

export function signatureExpiryDate(days = 7) {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000);
}

export function normalizeDateValue(value) {
  if (!value) return null;
  if (value.toDate) return value.toDate();
  const date = value instanceof Date ? value : new Date(value);
  return Number.isNaN(date.getTime()) ? null : date;
}

export function isDateExpired(value) {
  const date = normalizeDateValue(value);
  return !!date && date.getTime() <= Date.now();
}

export function publicTicketSnapshot(ticket, project = {}) {
  const {
    gcSignatureToken,
    gcSignatureLinkCreatedAt,
    gcSignatureLinkCreatedBy,
    gcSignatureLinkCreatedByName,
    ...safeTicket
  } = ticket || {};

  return {
    ...safeTicket,
    projectId: project.id || safeTicket.projectId || "",
    projectName: project.name || safeTicket.projectName || "",
    projectJobNumber: project.jobNumber || safeTicket.projectJobNumber || safeTicket.jobNumber || ""
  };
}

function boundedString(value, maxLength, required = false) {
  if (typeof value !== "string" || value.length > maxLength || (required && value.length === 0)) return null;
  return value;
}

export function publicTicketSignedView(request, baseTicket = {}) {
  const base = baseTicket && typeof baseTicket === "object" && !Array.isArray(baseTicket) ? baseTicket : {};
  const view = { ...base };
  if (!request || !["Signed", "Applied"].includes(request.status)) return view;
  const legacy = request.ticket && typeof request.ticket === "object" && !Array.isArray(request.ticket)
    ? request.ticket : {};
  const source = boundedString(request.contractorSignature, 200000, true) !== null ? request : legacy;
  const signature = boundedString(source.contractorSignature, 200000, true);
  const signedBy = boundedString(source.contractorSignedBy, 120, true);
  const signedAt = boundedString(source.contractorSignedAt, 40, true);
  if (signature === null || signedBy === null || signedAt === null) return view;
  const signatureType = ["drawn", "typed"].includes(source.contractorSignatureType)
    ? source.contractorSignatureType : "typed";
  return {
    ...view,
    status: "GC Signed",
    contractorSignature: signature,
    contractorSignatureType: signatureType,
    contractorTypedSignature: boundedString(source.contractorTypedSignature, 120) ?? "",
    contractorSignedBy: signedBy,
    contractorCompany: boundedString(source.contractorCompany, 160) ?? "",
    contractorSignedAt: signedAt,
    gcSignatureStatus: "Signed"
  };
}

export function publicSafetySignedView(request, baseSafetyData = {}) {
  const base = baseSafetyData && typeof baseSafetyData === "object" && !Array.isArray(baseSafetyData)
    ? baseSafetyData : {};
  const originalRows = Array.isArray(base.signIns) ? base.signIns : [];
  const view = { ...base, signIns: originalRows.slice() };
  if (!request || request.status !== "Signed") return view;
  const signedBy = boundedString(request.signedBy, 120, true);
  const signature = boundedString(request.typedSignature, 120, true);
  const signedAt = boundedString(request.signedAt, 40, true);
  if (signedBy === null || signature === null || signedAt === null) return view;
  const requestId = boundedString(request.id, 180, true);
  const duplicate = view.signIns.some(row => row && row.source === "crew-link" && (
    requestId !== null ? row.publicSafetySignatureId === requestId : row.signedAt === signedAt
  ));
  if (!duplicate) view.signIns.push({
    row: view.signIns.length + 1,
    printName: signedBy,
    signature,
    signedAt,
    source: "crew-link",
    ...(requestId !== null ? { publicSafetySignatureId: requestId } : {})
  });
  return view;
}

export async function writeClipboardText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (e) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.focus();
    ta.select();
    const copied = document.execCommand("copy");
    ta.remove();
    return copied;
  }
}
