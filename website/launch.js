const player = document.querySelector('#player');
const video = player.querySelector('video');
const message = player.querySelector('[role="alert"]');

function showError() {
  video.hidden = true;
  message.hidden = false;
}

video.addEventListener('error', showError);
for (const button of document.querySelectorAll('[data-launch]')) {
  button.setAttribute('aria-haspopup', 'dialog');
  button.addEventListener('click', () => {
    message.hidden = true;
    video.hidden = false;
    player.showModal();
    if (video.error) video.load();
    video.play().catch(error => {
      // If autoplay is restricted, the native play button is still available.
      if (error.name === 'NotSupportedError') showError();
    });
  });
}
player.querySelector('.close').addEventListener('click', () => player.close());
player.addEventListener('click', event => {
  if (event.target === player) player.close();
});
player.addEventListener('close', () => {
  video.pause();
  video.currentTime = 0;
});
document.addEventListener('visibilitychange', () => {
  if (document.hidden) video.pause();
});
