<template>
  <div class="studio-fullscreen">
    <slot />
  </div>
</template>

<style scoped>
.studio-fullscreen { height: 100vh; display: flex; flex-direction: column; overflow: hidden; background: var(--bg-base); }

@media (max-width: 1024px) {
  .studio-fullscreen {
    height: auto;
    min-height: 100vh;
    min-height: 100dvh;
    overflow: visible;
  }
}
</style>
