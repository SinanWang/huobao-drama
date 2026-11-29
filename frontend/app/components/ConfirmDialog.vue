<template>
  <Teleport to="body">
    <div v-if="open" class="overlay" @click.self="!loading && emit('cancel')">
      <div class="dialog confirm-dialog" role="alertdialog" aria-modal="true" :aria-label="effectiveTitle">
        <div class="confirm-icon" :class="`is-${variant}`">
          <AlertTriangle v-if="variant === 'warning'" :size="20" :stroke-width="1.8" />
          <Trash2 v-else :size="20" :stroke-width="1.8" />
        </div>
        <h2 class="confirm-title">{{ effectiveTitle }}</h2>
        <p class="confirm-message">{{ message }}</p>
        <div class="confirm-actions">
          <button type="button" class="btn" :disabled="loading" @click="emit('cancel')">{{ t('common.cancel') }}</button>
          <button type="button" class="btn" :class="variant === 'danger' ? 'confirm-danger-btn' : 'btn-primary'" :disabled="loading" @click="emit('confirm')">
            <Loader2 v-if="loading" :size="13" class="animate-spin" />
            {{ loading ? effectiveLoadingText : effectiveConfirmText }}
          </button>
        </div>
      </div>
    </div>
  </Teleport>
</template>

<script setup>
import { Trash2, AlertTriangle, Loader2 } from 'lucide-vue-next'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()

const props = defineProps({
  open: { type: Boolean, default: false },
  variant: { type: String, default: 'danger' },
  // 缺省回退组件内 t()，调用方仍可显式覆盖
  title: { type: String, default: '' },
  message: { type: String, default: '' },
  confirmText: { type: String, default: '' },
  loadingText: { type: String, default: '' },
  loading: { type: Boolean, default: false },
})

const emit = defineEmits(['confirm', 'cancel'])

const effectiveTitle = computed(() => props.title || t('components.confirmDialog.title'))
const effectiveConfirmText = computed(() => props.confirmText || t('common.delete'))
const effectiveLoadingText = computed(() => props.loadingText || t('common.deleteLoading'))

function onKeydown(e) {
  if (props.loading) return
  if (e.key === 'Escape') {
    e.preventDefault()
    emit('cancel')
    return
  }
  if (e.key === 'Enter') {
    const target = e.target instanceof Element ? e.target : null
    // 尊重焦点所在按钮/链接/表单控件的原生回车行为，避免落在「取消」按钮时反向触发确认
    if (target?.closest('button, a, input, select, textarea, [role="button"]')) return
    e.preventDefault()
    emit('confirm')
  }
}

watch(() => props.open, (v) => {
  if (!import.meta.client) return
  if (v) window.addEventListener('keydown', onKeydown)
  else window.removeEventListener('keydown', onKeydown)
}, { immediate: true })

onUnmounted(() => {
  if (import.meta.client) window.removeEventListener('keydown', onKeydown)
})
</script>

<style scoped>
.confirm-dialog {
  width: 400px;
  max-width: calc(100vw - 48px);
  padding: 28px 24px 20px;
  align-items: center;
  text-align: center;
}
.confirm-icon {
  width: 52px;
  height: 52px;
  border-radius: 50%;
  background: var(--action-danger-bg);
  color: var(--action-danger);
  display: flex;
  align-items: center;
  justify-content: center;
  margin-bottom: 14px;
}
.confirm-icon.is-warning {
  background: var(--warning-bg);
  color: var(--warning);
}
.confirm-icon.is-primary {
  background: var(--accent-bg);
  color: var(--accent-text);
}
.confirm-title {
  font-size: 16px;
  font-weight: 700;
  letter-spacing: -0.01em;
  color: var(--text-0);
}
.confirm-message {
  margin-top: 8px;
  font-size: 13px;
  line-height: 1.65;
  color: var(--text-2);
  max-width: 320px;
  word-break: break-word;
}
.confirm-actions {
  display: flex;
  gap: 10px;
  width: 100%;
  margin-top: 22px;
}
.confirm-actions .btn { flex: 1; }
.confirm-danger-btn {
  background: var(--action-danger);
  color: var(--on-accent);
}
.confirm-danger-btn:hover { background: var(--action-danger-solid-hover); color: var(--on-accent); }
.confirm-danger-btn:disabled { opacity: 0.6; }
</style>
