package org.min.android.service

import org.junit.Assert.assertEquals
import org.junit.Test
import org.min.android.ui.chat.MsgStatus
import uniffi.min_ffi.MsgStatus as FfiMsgStatus

/**
 * Регресс-сеть: FFI [FfiMsgStatus] → UI [MsgStatus] (см. [mapStatus]).
 * Ловит рассинхрон при изменении вариантов на Rust-стороне.
 */
class StatusMappingTest {

    @Test
    fun sending_maps_to_sending() {
        assertEquals(MsgStatus.SENDING, mapStatus(FfiMsgStatus.SENDING))
    }

    @Test
    fun delivered_maps_to_delivered() {
        assertEquals(MsgStatus.DELIVERED, mapStatus(FfiMsgStatus.DELIVERED))
    }

    @Test
    fun failed_maps_to_failed() {
        assertEquals(MsgStatus.FAILED, mapStatus(FfiMsgStatus.FAILED))
    }

    /** Единица 12: заметка «Избранного» — своё значение, не DELIVERED. */
    @Test
    fun local_maps_to_local() {
        assertEquals(MsgStatus.LOCAL, mapStatus(FfiMsgStatus.LOCAL))
    }

    @Test
    fun every_ffi_variant_is_covered() {
        // when() в mapStatus exhaustive — упадёт компиляцией при новом
        // FFI-варианте; этот тест фиксирует намерение «маппинг тотален».
        FfiMsgStatus.entries.forEach { mapStatus(it) }
        // Четвёртый вариант — `StoredOnNode` (конверт принят propagation-нодой
        // на хранение, `dd16dee`); UI показывает его как SENDING, своего значка
        // пока нет. Литерал стоял `3` и был красным с того самого коммита:
        // гейт единицы гонял только assemble+lint, Kotlin-юниты не запускал
        // никто. Расхождение нашлось, когда гейт расширили до
        // `testDebugUnitTest` (единица 10).
        // Пятый вариант — `Local` (заметка «Избранного», единица 12).
        assertEquals(5, FfiMsgStatus.entries.size)
    }
}
