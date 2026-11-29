// Both a generated form and a handwritten form use the server's field/statement IDs.
// This example renders ordinary screen inputs and consent. Authentication widgets use the SDK's
// emailCode/passkey/social methods; they are not ordinary profile answers.
export function visibleParts(step) {
  const methods = step.config?.output_handles ?? [];
  const visible = (condition) =>
    !condition ||
    condition.mode === "always" ||
    (condition.mode === "feature_enabled" &&
      methods.includes(condition.feature));
  let rowVisible = true;
  return (step.config?.screen?.fields ?? []).filter((part) => {
    if (part.block_type === "layout_row") {
      rowVisible = visible(part.display_condition);
      return false;
    }
    return rowVisible && visible(part.display_condition);
  });
}

export function renderForm(form, step, { humanVerification } = {}) {
  form.replaceChildren();
  for (const part of visibleParts(step)) {
    const type = part.block_type ?? "identity_field";
    if (type === "heading" || type === "text") {
      const text = document.createElement(type === "heading" ? "h2" : "p");
      text.textContent = part.text ?? part.label;
      form.append(text);
      continue;
    }
    if (type === "security_verification") {
      const container = document.createElement("div");
      const response = document.createElement("input");
      response.type = "hidden";
      response.name = "human_verification_response";
      form.append(container, response);
      if (humanVerification)
        humanVerification(container, (token) => {
          response.value = token ?? "";
        });
      else
        container.textContent = "Human Verification widget must be configured.";
      continue;
    }
    if (!["identity_field", "select", "radio", "checkbox"].includes(type))
      continue;
    const label = document.createElement("label");
    label.textContent = part.label;
    const control = document.createElement(
      type === "select" ? "select" : "input",
    );
    control.name = part.field;
    if (type === "checkbox" || part.value_type === "boolean")
      control.type = "checkbox";
    else if (type === "radio") {
      for (const option of part.options ?? []) {
        const choice = document.createElement("label");
        const input = document.createElement("input");
        input.type = "radio";
        input.name = part.field;
        input.value = option.value;
        choice.append(input, document.createTextNode(option.label));
        form.append(choice);
      }
      continue;
    } else if (type === "select") {
      control.add(new Option("", ""));
      for (const option of part.options ?? [])
        control.add(new Option(option.label, option.value));
    } else control.type = "text";
    label.append(control);
    form.append(label);
  }
  for (const item of step.content?.consent_policy?.items ?? []) {
    const group = document.createElement("fieldset");
    const legend = document.createElement("legend");
    legend.textContent = item.title;
    const description = document.createElement("p");
    // inline_content may contain markup; this minimal example displays it as text.
    description.textContent = item.inline_content ?? item.description;
    group.append(legend, description);
    if (item.document_url) {
      const url = new URL(item.document_url, location.href);
      if (["http:", "https:"].includes(url.protocol)) {
        const link = document.createElement("a");
        link.href = url.href;
        link.textContent = item.title;
        group.append(link);
      }
    }
    if (item.content_mode === "radio") {
      for (const option of item.options ?? []) {
        const label = document.createElement("label");
        const control = document.createElement("input");
        control.type = "radio";
        control.name = `consent-value:${item.statement_id}`;
        control.value = option.value;
        label.append(control, document.createTextNode(option.label));
        group.append(label);
      }
    } else if (item.checkbox_mode !== "none") {
      const control = document.createElement("input");
      control.type = "checkbox";
      control.name = `consent:${item.statement_id}`;
      control.checked = item.checkbox_default_checked === true;
      group.append(control);
    }
    form.append(group);
  }
  const button = document.createElement("button");
  button.type = "submit";
  button.textContent = "Continue";
  form.append(button);
}

export function readForm(form, step) {
  const data = new FormData(form);
  const fields = {};
  for (const part of visibleParts(step)) {
    const type = part.block_type ?? "identity_field";
    if (!["identity_field", "select", "radio", "checkbox"].includes(type))
      continue;
    // A missing hand-bound control is a schema mismatch, not an empty submitted answer.
    if (!form.elements.namedItem(part.field))
      throw new Error(`Missing form control: ${part.field}`);
    fields[part.field] =
      type === "checkbox" || part.value_type === "boolean"
        ? data.has(part.field)
        : (data.get(part.field)?.toString() ?? null);
  }
  const decisions = {},
    selected = {};
  for (const item of step.content?.consent_policy?.items ?? []) {
    if (item.content_mode === "radio") {
      const name = `consent-value:${item.statement_id}`;
      if (!form.elements.namedItem(name))
        throw new Error(`Missing consent control: ${item.statement_id}`);
      const value = data.get(name)?.toString();
      if (value) {
        selected[item.statement_id] = value;
        decisions[item.statement_id] = "selected";
      }
    } else if (item.checkbox_mode !== "none") {
      const name = `consent:${item.statement_id}`;
      if (!form.elements.namedItem(name))
        throw new Error(`Missing consent control: ${item.statement_id}`);
      decisions[item.statement_id] = data.has(name) ? "granted" : "denied";
    }
  }
  return {
    fields,
    consent_item_decisions: decisions,
    consent_item_selected_values: selected,
  };
}

export function showError(form, error) {
  form
    .querySelectorAll("[aria-invalid]")
    .forEach((input) => input.removeAttribute("aria-invalid"));
  const control = error.field ? form.elements.namedItem(error.field) : null;
  if (control instanceof HTMLElement) {
    control.setAttribute("aria-invalid", "true");
    control.focus();
  }
  // The caller shows message/problem in its own alert. Consent and conflict errors may be form-wide.
  return error.message;
}

/** Use the same field bindings for email or Passkey registration. The proof is fresh per send. */
export function readAuthenticationForm(form, step) {
  const { fields } = readForm(form, step);
  const data = new FormData(form);
  const proof =
    data.get("human_verification_response") ??
    data.get("cf-turnstile-response");
  return {
    customFields: fields,
    humanVerificationResponse: proof?.toString() || undefined,
  };
}
