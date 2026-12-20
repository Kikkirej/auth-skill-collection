// Copy buttons, the skill search, the policy demo and the parameter filter. The pages are readable without this file.
document.documentElement.classList.add("js");

async function copy(button, source) {
  const label = button.dataset.label ??= button.textContent;
  try {
    await navigator.clipboard.writeText(source.textContent.trim());
    button.textContent = button.dataset.copy ? "Copied. Now paste it" : "Copied";
  } catch {
    getSelection().selectAllChildren(source);
    button.textContent = "Selected. Copy it now";
  }
  clearTimeout(button.timer);
  button.timer = setTimeout(() => { button.textContent = label; }, 2500);
}

for (const button of document.querySelectorAll("[data-copy]")) {
  button.setAttribute("aria-live", "polite");
  button.addEventListener("click", () => copy(button, document.getElementById(button.dataset.copy)));
}
for (const pre of document.querySelectorAll("pre:not([data-plain])")) {
  const box = document.createElement("div");
  box.className = "code";
  pre.replaceWith(box);
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Copy";
  button.setAttribute("aria-live", "polite");
  button.addEventListener("click", () => copy(button, pre));
  box.append(pre, button);
}

const find = document.getElementById("find");
if (find) {
  const rows = [...document.querySelectorAll(".group li")];
  const update = () => {
    const words = find.elements.text.value.toLowerCase().split(/\s+/).filter(Boolean);
    let shown = 0;
    for (const row of rows) {
      const text = `${row.textContent} ${row.dataset.search}`.toLowerCase();
      row.hidden = !words.every((word) => text.includes(word));
      if (!row.hidden) shown++;
    }
    for (const group of document.querySelectorAll(".group")) {
      const matches = group.querySelectorAll("li:not([hidden])").length;
      group.hidden = !matches;
      const link = document.querySelector(`.kinds a[href="#${group.id}"]`);
      link.hidden = !matches;
      link.querySelector("span").textContent = matches;
    }
    find.querySelector("[role=status]").textContent = !shown ? "No skill matches. Try another word."
      : words.length ? `${shown} of ${rows.length} skills` : `${rows.length} skills`;
  };
  const clear = () => { find.reset(); update(); };
  // A link to a group must work while a search hides it.
  for (const link of document.querySelectorAll('a[href="#review"], a[href="#setup"]')) link.addEventListener("click", clear);
  find.addEventListener("input", update);
  find.addEventListener("submit", (event) => event.preventDefault());
  update();
}

const demo = document.getElementById("try");
if (demo) {
  const update = () => {
    for (const pane of demo.querySelectorAll(".pane")) {
      pane.hidden = pane.dataset.rule !== demo.elements.rule.value;
      const option = demo.elements[pane.dataset.rule].value;
      const record = pane.querySelector(".record");
      const states = [...pane.querySelectorAll(".state")].filter((state) => state.dataset.option === option);
      record.hidden = states.length < 2;
      const recorded = !record.hidden && record.firstElementChild.checked;
      const current = states.find((state) => state.dataset.recorded === String(recorded));
      for (const state of pane.querySelectorAll(".state")) state.hidden = state !== current;
      for (const layer of pane.querySelectorAll("[data-layer]")) {
        layer.classList.toggle("wins", layer.dataset.layer === current.dataset.source);
      }
    }
  };
  demo.addEventListener("change", update);
  demo.addEventListener("submit", (event) => event.preventDefault());
  update();
}

const filter = document.getElementById("filter");
if (filter) {
  const rows = [...document.querySelectorAll("tr[data-scope]")];
  const wanted = new URLSearchParams(location.search).get("scope");
  const choice = [...filter.elements.scope].find((input) => input.value === wanted);
  if (choice) choice.checked = true;
  const update = () => {
    const scope = filter.elements.scope.value;
    const text = filter.elements.text.value.trim().toLowerCase();
    let shown = 0;
    for (const row of rows) {
      row.hidden = !((scope === "all" || row.dataset.scope.split(" ").includes(scope))
        && `${row.id} ${row.textContent}`.toLowerCase().includes(text));
      if (!row.hidden) shown++;
    }
    for (const section of document.querySelectorAll(".parameters")) {
      section.hidden = !section.querySelector("tr[data-scope]:not([hidden])");
      document.querySelector(`.sections a[href="#${section.querySelector("h3").id}"]`).hidden = section.hidden;
    }
    filter.querySelector("[role=status]").textContent = shown
      ? `${shown} of ${rows.length} parameters` : "No parameter matches. Try another word or area.";
  };
  filter.addEventListener("input", update);
  filter.addEventListener("submit", (event) => event.preventDefault());
  update();
  // Filtering moves the page, so go to the linked heading again.
  if (choice && location.hash) document.getElementById(decodeURIComponent(location.hash.slice(1)))?.scrollIntoView({ behavior: "instant" });
}
