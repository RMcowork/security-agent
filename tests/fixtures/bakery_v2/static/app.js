async function loadReviews() {
  const list = document.getElementById("reviews");
  const res = await fetch("/api/reviews");
  const reviews = await res.json();
  list.replaceChildren(
    ...reviews.map((r) => {
      const row = document.createElement("div");
      const author = document.createElement("b");
      author.textContent = r.author;
      row.append(author, document.createTextNode(": " + r.text));
      return row;
    })
  );
}

async function login(email, password) {
  const res = await fetch("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  return res.ok;
}

loadReviews();
