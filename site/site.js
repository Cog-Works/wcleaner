const menu = document.querySelector('.menu');
menu.hidden = false;
menu.addEventListener('click', () => {
  menu.setAttribute('aria-expanded', String(menu.getAttribute('aria-expanded') !== 'true'));
});
document.querySelector('nav').addEventListener('click', () => menu.setAttribute('aria-expanded', 'false'));
document.addEventListener('keydown', event => {
  if (event.key === 'Escape' && menu.getAttribute('aria-expanded') === 'true') {
    menu.setAttribute('aria-expanded', 'false');
    menu.focus();
  }
});

// Keep the direct MP4 link usable without dialog support or JavaScript.
const film = document.querySelector('#film');
const watch = document.querySelector('.watch');
const player = film.querySelector('video');
if (film.showModal && player.canPlayType('video/mp4')) {
  watch.setAttribute('aria-haspopup', 'dialog');
  watch.addEventListener('click', event => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    film.showModal();
    film.scrollTop = 0;
    // Native controls remain available if the browser requires another tap.
    player.play().catch(() => {});
  });
  film.addEventListener('close', () => {
    player.pause();
    player.currentTime = 0;
    film.querySelector('details').open = false;
  });
  film.addEventListener('click', event => {
    if (event.target === film) film.close();
  });
}

// A local illustration only: the checkboxes contain fixed sample sizes in KB.
const scan = document.querySelector('#scan');
const plan = document.querySelector('#plan');
const review = scan.querySelector('button');
const output = scan.querySelector('output');
function selected() {
  return [...scan.querySelectorAll('input:enabled:checked')];
}
function updateSummary() {
  const items = selected();
  const size = items.reduce((total, item) => total + Number(item.value), 0);
  output.value = `${items.length} selected · ${size >= 1000 ? `${size / 1000} MB` : `${size} KB`}`;
  review.disabled = !items.length;
}
review.hidden = false;
scan.addEventListener('change', updateSummary);
window.addEventListener('pageshow', updateSummary);
scan.addEventListener('submit', event => {
  event.preventDefault();
  updateSummary();
  if (review.disabled) return;
  plan.querySelector('p').textContent = output.value;
  plan.querySelector('ul').replaceChildren(...selected().map(item => {
    const entry = document.createElement('li');
    entry.textContent = item.closest('label').querySelector('small').textContent;
    return entry;
  }));
  scan.hidden = true;
  plan.hidden = false;
  plan.querySelector('h3').focus({preventScroll: true});
});
plan.querySelector('button').addEventListener('click', () => {
  plan.hidden = true;
  scan.hidden = false;
  review.focus({preventScroll: true});
});
