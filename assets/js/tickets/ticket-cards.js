import { money } from "../utils/format.js";

export function isTicketReference(projectId, ticketId) {
  return typeof projectId === "string" && projectId.length > 0
    && typeof ticketId === "string" && ticketId.length > 0;
}

// Stored IDs and labels are untrusted data, including on older tickets. Never
// interpolate them into HTML, event-handler source, selectors or element IDs.
export function renderTicketCards(list, tickets, { projectId, projectView = false, onOpen }) {
  const document = list.ownerDocument;
  const fragment = document.createDocumentFragment();
  const element = (tag, className, text) => {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined) node.textContent = String(text);
    return node;
  };

  for (const ticket of tickets) {
    const cardProjectId = projectView ? projectId : ticket.projectId;
    const ticketId = ticket.id;
    const card = element("div", projectView ? "ticket-card project-record-tab" : "ticket-card");
    card.setAttribute("role", "button");
    if (isTicketReference(cardProjectId, ticketId)) {
      card.tabIndex = 0;
      // Capture the exact primitive values rather than consulting mutable
      // currentProject state when the viewer clicks a previously rendered card.
      card.addEventListener("click", () => onOpen(cardProjectId, ticketId));
      card.addEventListener("keydown", event => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          if (!event.repeat) card.click();
        }
      });
    } else {
      card.setAttribute("aria-disabled", "true");
      card.title = "Ticket reference unavailable. Refresh and try again.";
    }

    const head = element("div", projectView ? "ticket-card-head" : "");
    if (!projectView) {
      head.style.cssText = "display:flex;justify-content:space-between;gap:12px;align-items:flex-start;flex-wrap:wrap;";
    }
    const details = element("div");
    details.append(element("h4", "", ticket.ticketNo || "Extra Work Ticket"));
    const meta = element("div", "ticket-meta");
    const labels = projectView
      ? [ticket.date, ticket.status, ticket.authorizedBy]
      : [ticket.projectName || "Project", ticket.projectJobNumber, ticket.date, ticket.authorizedBy, ticket.status];
    for (const label of labels) {
      if (label) meta.append(element("span", "", ` ${label}`));
    }
    details.append(meta);
    head.append(details, element("div", "ticket-total", money(ticket.grandTotal || 0)));
    card.append(head);
    if (!projectView && ticket.description) {
      const description = String(ticket.description);
      const paragraph = element("p", "", description.slice(0, 180) + (description.length > 180 ? "..." : ""));
      paragraph.style.cssText = "margin-top:10px;color:var(--text);font-size:14px;line-height:1.45;";
      card.append(paragraph);
    }
    fragment.append(card);
  }
  list.replaceChildren(fragment);
}
