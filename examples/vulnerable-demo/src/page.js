// Intentionally insecure demo code. DO NOT SHIP.
function render(userInput) {
  // TODO: sanitize before inserting into the page
  document.getElementById("out").innerHTML = userInput;
}

function run(code) {
  return eval(code);
}
