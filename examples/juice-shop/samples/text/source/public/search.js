function showTerm(box) {
  const term = decodeURIComponent(location.hash.slice(1));
  box.innerHTML = '<h2>Results for ' + term + '</h2>';
}
