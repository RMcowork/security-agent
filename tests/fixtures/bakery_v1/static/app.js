const SMS_KEY = "sms_live_9f8e7d6c5b4a3210";
const token = localStorage.getItem("token");

async function loadReviews() {
  const res = await fetch("/api/reviews");
  const reviews = await res.json();
  document.getElementById("reviews").innerHTML = reviews
    .map((r) => `<b>${r.author}</b>: ${r.text}`)
    .join("");
}

async function login(email, password) {
  const res = await fetch("/api/login", {
    method: "POST",
    body: JSON.stringify({ email, password }),
  });
  const data = await res.json();
  localStorage.setItem("token", data.token);
}

loadReviews();
