package id.appauditor.app.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import id.appauditor.model.Rating
import id.appauditor.model.Severity

fun severityColor(s: Severity): Color = when (s) {
    Severity.CRITICAL -> Color(0xFFB71C1C)
    Severity.HIGH -> Color(0xFFE65100)
    Severity.MEDIUM -> Color(0xFFF9A825)
    Severity.LOW -> Color(0xFF1565C0)
}

fun ratingColor(r: Rating): Color = when (r) {
    Rating.GOOD -> Color(0xFF2E7D32)
    Rating.NEEDS_IMPROVEMENT -> Color(0xFFF9A825)
    Rating.POOR -> Color(0xFFB71C1C)
}

fun scoreColor(score: Int): Color = when {
    score >= 80 -> Color(0xFF2E7D32)
    score >= 60 -> Color(0xFFF9A825)
    score >= 40 -> Color(0xFFE65100)
    else -> Color(0xFFB71C1C)
}

@Composable
fun SeverityChip(s: Severity, modifier: Modifier = Modifier) {
    Box(
        modifier.background(severityColor(s), RoundedCornerShape(6.dp)).padding(horizontal = 8.dp, vertical = 2.dp)
    ) {
        Text(s.label.uppercase(), color = Color.White, fontSize = 11.sp, fontWeight = FontWeight.Bold)
    }
}

@Composable
fun HealthScoreGauge(score: Int?, modifier: Modifier = Modifier) {
    val value = score ?: 0
    val track = MaterialTheme.colorScheme.surfaceVariant
    val color = scoreColor(value)
    Box(modifier.size(150.dp), contentAlignment = Alignment.Center) {
        Canvas(Modifier.fillMaxSize()) {
            val stroke = 16.dp.toPx()
            val pad = stroke / 2
            val sz = Size(size.width - stroke, size.height - stroke)
            drawArc(track, 135f, 270f, false, Offset(pad, pad), sz, style = Stroke(stroke, cap = StrokeCap.Round))
            drawArc(color, 135f, 270f * value / 100f, false, Offset(pad, pad), sz, style = Stroke(stroke, cap = StrokeCap.Round))
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(score?.toString() ?: "-", fontSize = 38.sp, fontWeight = FontWeight.Bold, color = color)
            Text("Health Score", fontSize = 11.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
fun SectionTitle(text: String) {
    Text(text, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.padding(vertical = 8.dp))
}

@Composable
fun LabeledValue(label: String, value: String?) {
    if (value.isNullOrBlank()) return
    Column(Modifier.padding(vertical = 4.dp)) {
        Text(label, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodyMedium)
    }
}
